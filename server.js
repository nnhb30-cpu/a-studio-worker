import express from "express";
import fs from "fs";
import fsp from "fs/promises";
import os from "os";
import path from "path";
import crypto from "crypto";
import { spawn } from "child_process";
import { createClient } from "@supabase/supabase-js";

const app = express();
app.use(express.json({ limit: "2mb" }));

const PORT = process.env.PORT || 8080;
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const CLIPS_BUCKET = process.env.CLIPS_BUCKET || "user-clips";
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";

if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error("Missing required Supabase env vars.");
  process.exit(1);
}

const authClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
const adminClient = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/health", (_req, res) => res.json({ ok: true }));

function runFfmpeg(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn("ffmpeg", ["-y", ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    proc.stderr.on("data", (d) => (stderr += d.toString()));
    proc.on("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`FFmpeg exited ${code}: ${stderr.slice(-600)}`));
    });
    proc.on("error", reject);
  });
}

function buildFilterGraph({ ratio, filterName, panX = 0, rotation = 0, flipped = false }) {
  const filters = [];

  if (rotation === 90) filters.push("transpose=1");
  else if (rotation === 180) filters.push("transpose=1,transpose=1");
  else if (rotation === 270) filters.push("transpose=2");

  if (flipped) filters.push("hflip");

  if (ratio === "9/16") {
    const shift = Math.max(-100, Math.min(100, Number(panX) || 0));
    const xExpr = `(iw-ow)/2 + (${shift}/100)*((iw-ow)/2)`;
    filters.push("scale=-2:1080:flags=lanczos", `crop=608:1080:${xExpr}:0`);
  } else if (ratio === "1/1") {
    filters.push("scale=1080:1080:force_original_aspect_ratio=increase:flags=lanczos", "crop=1080:1080");
  } else if (ratio === "16/9") {
    filters.push("scale=1920:-2:flags=lanczos", "crop=1920:1080");
  } else {
    filters.push("scale='min(1920,iw)':'-2':flags=lanczos");
  }

  const presets = {
    auto: "eq=contrast=1.12:saturation=1.18:brightness=0.04,unsharp=5:5:0.6:3:3:0.3",
    warm: "eq=saturation=1.25:brightness=0.04,colorbalance=rs=0.12:gs=0.05:bs=-0.12",
    cool: "eq=saturation=0.95:brightness=0.02,colorbalance=rs=-0.12:gs=0.02:bs=0.15",
    cinema: "eq=contrast=1.18:saturation=0.88:brightness=-0.04",
    vivid: "eq=contrast=1.1:saturation=1.45:brightness=0.05",
  };
  if (presets[filterName]) filters.push(presets[filterName]);

  filters.push("format=yuv420p");
  return filters.join(",");
}

async function downloadToFile(url, destPath) {
  const resp = await fetch(url);
  if (!resp.ok || !resp.body) throw new Error(`Failed to fetch source (${resp.status})`);
  const fileStream = fs.createWriteStream(destPath);
  for await (const chunk of resp.body) {
    fileStream.write(chunk);
  }
  await new Promise((resolve, reject) => {
    fileStream.end();
    fileStream.on("finish", resolve);
    fileStream.on("error", reject);
  });
}

app.post("/api/render", async (req, res) => {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Missing Bearer token" });

  const { data: userData, error: authErr } = await authClient.auth.getUser(token);
  const user = userData?.user;
  if (authErr || !user) return res.status(401).json({ error: "Invalid session" });

  const {
    sourceUrl,
    storagePath,
    trimStart = 0,
    trimEnd = 0,
    speed = 1,
    muted = false,
    ratio = "original",
    filter = "none",
    panX = 0,
    rotation = 0,
    flipped = false,
    filename = "a-studio-export.mp4",
  } = req.body || {};

  let inputUrl = sourceUrl;
  if (!inputUrl && storagePath) {
    if (!storagePath.startsWith(`${user.id}/`)) {
      return res.status(403).json({ error: "Forbidden storagePath" });
    }
    const { data: signed, error: signErr } = await adminClient.storage
      .from(CLIPS_BUCKET)
      .createSignedUrl(storagePath, 120);
    if (signErr || !signed?.signedUrl) {
      return res.status(400).json({ error: "Cannot sign source storagePath" });
    }
    inputUrl = signed.signedUrl;
  }

  if (!inputUrl) return res.status(400).json({ error: "sourceUrl or storagePath required" });

  const jobId = crypto.randomUUID();
  const workDir = path.join(os.tmpdir(), `a-studio-${jobId}`);
  const inputPath = path.join(workDir, "input.bin");
  const outputPath = path.join(workDir, "output.mp4");

  try {
    await fsp.mkdir(workDir, { recursive: true });
    await downloadToFile(inputUrl, inputPath);

    const args = [];
    const startSec = Math.max(0, Number(trimStart) || 0);
    const endSec = Number(trimEnd) || 0;
    if (startSec > 0) args.push("-ss", String(startSec));
    if (endSec > startSec) args.push("-to", String(endSec));

    args.push("-i", inputPath);

    const vf = buildFilterGraph({ ratio, filterName: filter, panX, rotation, flipped });
    const safeSpeed = [0.5, 1, 1.5, 2].includes(Number(speed)) ? Number(speed) : 1;
    const finalVf = safeSpeed !== 1 ? `${vf},setpts=${(1 / safeSpeed).toFixed(4)}*PTS` : vf;

    args.push("-vf", finalVf);

    if (muted) {
      args.push("-an");
    } else {
      const af = safeSpeed !== 1 ? `atempo=${safeSpeed}` : "anull";
      args.push("-af", af, "-c:a", "aac", "-b:a", "160k");
    }

    args.push(
      "-c:v", "libx264",
      "-preset", "veryfast",
      "-crf", "20",
      "-movflags", "+faststart",
      outputPath
    );

    await runFfmpeg(args);

    const safeName = String(filename).replace(/[^\w.-]/g, "_").replace(/\.\w+$/, "") + ".mp4";
    const outStoragePath = `${user.id}/${Date.now()}-${safeName}`;
    const outBuffer = await fsp.readFile(outputPath);

    const { error: upErr } = await adminClient.storage
      .from(CLIPS_BUCKET)
      .upload(outStoragePath, outBuffer, { contentType: "video/mp4", upsert: false });
    if (upErr) throw upErr;

    const { data: clipRow, error: dbErr } = await adminClient
      .from("clips")
      .insert({
        user_id: user.id,
        filename: safeName,
        source_label: "خادم FFmpeg (MP4)",
        storage_path: outStoragePath,
      })
      .select()
      .single();
    if (dbErr) throw dbErr;

    const { data: signedOut } = await adminClient.storage
      .from(CLIPS_BUCKET)
      .createSignedUrl(outStoragePath, 3600);

    return res.json({
      clip: {
        id: clipRow.id,
        storagePath: outStoragePath,
        isCloud: true,
        blob: null,
        url: signedOut?.signedUrl || "",
        filename: clipRow.filename,
        sourceLabel: clipRow.source_label,
        timestamp: new Date(clipRow.created_at || Date.now()).getTime(),
      },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: err?.message || "Render failed" });
  } finally {
    await fsp.rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
});

app.listen(PORT, () => {
  console.log(`FFmpeg worker listening on :${PORT}`);
});
