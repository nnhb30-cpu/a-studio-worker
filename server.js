import express from "express";
import fs from "fs";
import fsp from "fs/promises";
import os from "os";
import path from "path";
import crypto from "crypto";
import dns from "dns/promises";
import net from "net";
import { spawn } from "child_process";
import { Transform } from "stream";
import { pipeline } from "stream/promises";
import { createClient } from "@supabase/supabase-js";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

function envInt(name, fallback, min, max) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    console.error(`Invalid ${name}; expected an integer between ${min} and ${max}.`);
    process.exit(1);
  }
  return value;
}

const PORT = envInt("PORT", 8080, 1, 65535);
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const CLIPS_BUCKET = process.env.CLIPS_BUCKET || "user-clips";
// Comma-separated exact origins, e.g. https://example.com,https://www.example.com
// Intentionally no "*" default: set ALLOWED_ORIGIN to your site origin(s).
const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGIN || "")
    .split(",")
    .map((value) => value.trim().replace(/\/$/, ""))
    .filter((value) => value && value !== "*")
);
const MAX_INPUT_BYTES = envInt("MAX_INPUT_MB", 35, 1, 1024) * 1024 * 1024;
const MAX_OUTPUT_BYTES = envInt("MAX_OUTPUT_MB", 100, 1, 2048) * 1024 * 1024;
const DOWNLOAD_TIMEOUT_MS = envInt("DOWNLOAD_TIMEOUT_MS", 60_000, 1_000, 600_000);
const FFMPEG_TIMEOUT_MS = envInt("FFMPEG_TIMEOUT_MS", 480_000, 1_000, 3_600_000);
const FFMPEG_THREADS = envInt("FFMPEG_THREADS", 2, 1, 32);
const MAX_CONCURRENT_RENDERS = envInt("MAX_CONCURRENT_RENDERS", 2, 1, 32);
const RATE_LIMIT_MAX = envInt("RATE_LIMIT_MAX", 10, 1, 10_000);
const RATE_LIMIT_WINDOW_MS = envInt("RATE_LIMIT_WINDOW_MS", 60_000, 1_000, 3_600_000);
const MAX_REDIRECTS = 3;
const STDERR_CAP = 8_192;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error("Missing required Supabase env vars.");
  process.exit(1);
}

try {
  const supabaseUrl = new URL(SUPABASE_URL);
  const isLocalHttp =
    supabaseUrl.protocol === "http:" &&
    ["localhost", "127.0.0.1", "::1"].includes(supabaseUrl.hostname);
  if (supabaseUrl.protocol !== "https:" && !isLocalHttp) throw new Error("bad protocol");
} catch {
  console.error("SUPABASE_URL must be a valid HTTPS URL (HTTP is allowed only for localhost).");
  process.exit(1);
}

const authClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
const adminClient = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.publicMessage = message;
  }
}

function redact(value) {
  return String(value?.stack || value?.message || value || "Unknown error")
    .replace(/https?:\/\/\S+/gi, "[redacted-url]")
    .replace(/Bearer\s+\S+/gi, "Bearer [redacted]")
    .slice(0, 4_000);
}

app.use((req, res, next) => {
  req.requestId = crypto.randomUUID();
  res.setHeader("X-Request-Id", req.requestId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");

  const origin = req.headers.origin?.replace(/\/$/, "");
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
    res.setHeader("Access-Control-Max-Age", "600");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/health", (_req, res) => res.json({ ok: true }));

// --- SSRF protection -------------------------------------------------------

function isPrivateOrReservedIp(ip) {
  const version = net.isIP(ip);
  if (version === 4) {
    const [a, b, c] = ip.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 192 && b === 31 && c === 196) ||
      (a === 192 && b === 52 && c === 193) ||
      (a === 192 && b === 88 && c === 99) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 175 && c === 48) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      a >= 224
    );
  }
  if (version === 6) {
    const lower = ip.toLowerCase().replace(/^\[|\]$/g, "");
    if (lower.startsWith("::ffff:")) {
      const mapped = lower.slice("::ffff:".length);
      return net.isIP(mapped) === 4 ? isPrivateOrReservedIp(mapped) : true;
    }
    // Only global unicast 2000::/3, excluding documentation/benchmarking/
    // Teredo/6to4 ranges that can embed or obscure another address.
    if (!/^[23][0-9a-f]{3}:/.test(lower)) return true;
    return (
      lower.startsWith("2001:db8:") ||
      lower.startsWith("2001:0002:") ||
      lower.startsWith("2001:2:") ||
      lower.startsWith("2001:0000:") ||
      lower.startsWith("2001:0:") ||
      lower.startsWith("2002:")
    );
  }
  return true;
}

async function validatePublicHttpsUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new HttpError(400, "Invalid sourceUrl");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    (url.port && url.port !== "443")
  ) {
    throw new HttpError(400, "Invalid sourceUrl");
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (
    !hostname ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname === "metadata.google.internal" ||
    (!hostname.includes(".") && net.isIP(hostname) === 0)
  ) {
    throw new HttpError(400, "Invalid sourceUrl");
  }

  let addresses;
  if (net.isIP(hostname)) {
    addresses = [hostname];
  } else {
    try {
      addresses = (await dns.lookup(hostname, { all: true, verbatim: true })).map(
        (entry) => entry.address
      );
    } catch {
      throw new HttpError(400, "Invalid sourceUrl");
    }
  }
  if (!addresses.length || addresses.some(isPrivateOrReservedIp)) {
    throw new HttpError(400, "Invalid sourceUrl");
  }
  return url;
}

async function downloadToFile(rawUrl, destPath) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOWNLOAD_TIMEOUT_MS);
  try {
    let current = rawUrl;
    let resp;
    for (let redirect = 0; ; redirect += 1) {
      const url = await validatePublicHttpsUrl(current);
      resp = await fetch(url, {
        redirect: "manual",
        signal: controller.signal,
        headers: { Accept: "video/*,application/octet-stream" },
      });
      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const location = resp.headers.get("location");
        await resp.body?.cancel().catch(() => {});
        if (!location || redirect >= MAX_REDIRECTS) {
          throw new HttpError(400, "Invalid sourceUrl redirect");
        }
        current = new URL(location, url).toString();
        continue;
      }
      break;
    }

    if (!resp.ok || !resp.body) throw new HttpError(400, "Failed to fetch source");

    const contentType = (resp.headers.get("content-type") || "")
      .split(";")[0]
      .trim()
      .toLowerCase();
    if (
      contentType &&
      !contentType.startsWith("video/") &&
      !["application/octet-stream", "binary/octet-stream"].includes(contentType)
    ) {
      await resp.body.cancel().catch(() => {});
      throw new HttpError(400, "Source is not a video file");
    }

    const declaredLength = Number(resp.headers.get("content-length"));
    if (Number.isFinite(declaredLength) && declaredLength > MAX_INPUT_BYTES) {
      await resp.body.cancel().catch(() => {});
      throw new HttpError(413, "Source file is too large");
    }

    let received = 0;
    const limiter = new Transform({
      transform(chunk, _encoding, callback) {
        received += chunk.length;
        if (received > MAX_INPUT_BYTES) {
          callback(new HttpError(413, "Source file is too large"));
        } else {
          callback(null, chunk);
        }
      },
    });
    await pipeline(resp.body, limiter, fs.createWriteStream(destPath, { flags: "wx" }));
    if (received === 0) throw new HttpError(400, "Source file is empty");
  } catch (err) {
    if (err?.name === "AbortError") throw new HttpError(504, "Source download timed out");
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// --- FFmpeg ----------------------------------------------------------------

const activeFfmpeg = new Set();

function runFfmpeg(args, onProgress) {
  return new Promise((resolve, reject) => {
    const proc = spawn("ffmpeg", ["-y", "-nostdin", ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    activeFfmpeg.add(proc);
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      finish(new HttpError(504, "Render timed out"));
    }, FFMPEG_TIMEOUT_MS);

    function finish(err) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeFfmpeg.delete(proc);
      if (err) {
        err.ffmpegStderr = stderr;
        reject(err);
      } else {
        resolve();
      }
    }

    proc.stderr.on("data", (chunk) => {
      stderr = (stderr + chunk.toString()).slice(-STDERR_CAP);
    });
    let stdoutBuf = "";
    proc.stdout.on("data", (chunk) => {
      if (!onProgress) return;
      stdoutBuf += chunk.toString();
      let idx;
      while ((idx = stdoutBuf.indexOf("\n")) >= 0) {
        const line = stdoutBuf.slice(0, idx).trim();
        stdoutBuf = stdoutBuf.slice(idx + 1);
        const m = line.match(/^out_time_ms=(\d+)$/);
        if (m) onProgress(Number(m[1]) / 1_000_000);
      }
    });
    proc.on("error", () => finish(new Error("FFmpeg could not start")));
    proc.on("close", (code) => {
      if (code === 0) finish();
      else finish(new Error(`FFmpeg exited with code ${code}`));
    });
  });
}

const FILTER_PRESETS = new Map([
  ["auto", "eq=contrast=1.12:saturation=1.18:brightness=0.04,unsharp=5:5:0.6:3:3:0.3"],
  ["warm", "eq=saturation=1.25:brightness=0.04,colorbalance=rs=0.12:gs=0.05:bs=-0.12"],
  ["cool", "eq=saturation=0.95:brightness=0.02,colorbalance=rs=-0.12:gs=0.02:bs=0.15"],
  ["cinema", "eq=contrast=1.18:saturation=0.88:brightness=-0.04"],
  ["vivid", "eq=contrast=1.1:saturation=1.45:brightness=0.05"],
]);

// جودة المنصات: أبعاد مثالية لتيك توك/سناب/إنستغرام مع ترميز عالي
// المعدل حتى يصمد المقطع أمام ضغط المنصة عند الرفع.
const QUALITY_PRESETS = new Map([
  ["platform", { crf: 18, maxrate: "16M", bufsize: "32M", audio: "192k", enhance: true, x264Preset: "superfast" }],
  ["4k-ultra", { crf: 16, maxrate: "35M", bufsize: "70M", audio: "192k", enhance: true, x264Preset: "veryfast" }],
  ["1080-high", { crf: 18, maxrate: "16M", bufsize: "32M", audio: "192k", enhance: true, x264Preset: "superfast" }],
  ["720-med", { crf: 20, maxrate: "8M", bufsize: "16M", audio: "128k", enhance: false }],
  ["480-light", { crf: 22, maxrate: "4M", bufsize: "8M", audio: "96k", enhance: false }],
]);

const QUALITY_SIZES = new Map([
  ["platform", { "9/16": [1080, 1920], "1/1": [1080, 1080], "16/9": [1920, 1080], original: [1920, 1920] }],
  ["1080-high", { "9/16": [1080, 1920], "1/1": [1080, 1080], "16/9": [1920, 1080], original: [1920, 1920] }],
  ["4k-ultra", { "9/16": [2160, 3840], "1/1": [2160, 2160], "16/9": [3840, 2160], original: [3840, 3840] }],
  ["720-med", { "9/16": [720, 1280], "1/1": [720, 720], "16/9": [1280, 720], original: [1280, 1280] }],
  ["480-light", { "9/16": [480, 854], "1/1": [480, 480], "16/9": [854, 480], original: [854, 854] }],
]);

function targetSize(ratio, quality) {
  return QUALITY_SIZES.get(quality)[ratio];
}

function probeDurationSeconds(inputPath) {
  return new Promise((resolve) => {
    const proc = spawn("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", inputPath], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    const timer = setTimeout(() => { proc.kill("SIGKILL"); resolve(null); }, 15_000);
    proc.stdout.on("data", (c) => { out += c.toString(); });
    proc.on("error", () => { clearTimeout(timer); resolve(null); });
    proc.on("close", () => {
      clearTimeout(timer);
      const d = Number.parseFloat(out.trim());
      resolve(Number.isFinite(d) && d > 0 ? d : null);
    });
  });
}

function buildFilterGraph({ ratio, filterName, panX, rotation, flipped, quality }) {
  const filters = [];

  if (rotation === 90) filters.push("transpose=1");
  else if (rotation === 180) filters.push("transpose=1,transpose=1");
  else if (rotation === 270) filters.push("transpose=2");

  if (flipped) filters.push("hflip");

  // الفلتر والتحسين على دقة المصدر قبل التكبير: أسرع بكثير على
  // معالج Render المجاني، والنتيجة البصرية نفسها تقريبًا.
  const preset = FILTER_PRESETS.get(filterName);
  if (preset) filters.push(preset);

  // تحسين جودة المنصات: تقليل ضوضاء خفيف ثم شحذ خفيف،
  // لأن ضغط المنصات يأكل الحواف والتفاصيل أولاً.
  if (QUALITY_PRESETS.get(quality).enhance) {
    filters.push("hqdn3d=1.5:1.5:6:6");
    if (!preset) filters.push("eq=contrast=1.06:saturation=1.08:brightness=0.01");
    // CAS وdeband على دقة المصدر: نفس الأثر تقريبًا وذاكرة أقل بكثير.
    filters.push("cas=0.45", "deband");
  }

  const [targetW, targetH] = targetSize(ratio, quality);
  if (ratio === "original") {
    // لا تكبير فوق المصدر؛ فقط سقف أبعاد الجودة المختارة.
    filters.push(
      `scale='min(${targetW},iw)':'min(${targetH},ih)':force_original_aspect_ratio=decrease:force_divisible_by=2:flags=lanczos`
    );
  } else if (ratio === "9/16") {
    const xExpr = `(iw-ow)/2 + (${panX}/100)*((iw-ow)/2)`;
    filters.push(
      `scale=${targetW}:${targetH}:force_original_aspect_ratio=increase:flags=lanczos`,
      `crop=${targetW}:${targetH}:${xExpr}:0`
    );
  } else {
    filters.push(
      `scale=${targetW}:${targetH}:force_original_aspect_ratio=increase:flags=lanczos`,
      `crop=${targetW}:${targetH}`
    );
  }

  filters.push("format=yuv420p");
  return filters.join(",");
}

// --- Request validation ------------------------------------------------------

function parseNumber(value, field, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== "number" && typeof value !== "string") {
    throw new HttpError(400, `Invalid ${field}`);
  }
  if (typeof value === "string" && value.trim() === "") {
    throw new HttpError(400, `Invalid ${field}`);
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) throw new HttpError(400, `Invalid ${field}`);
  return parsed;
}

function parseBoolean(value, field, fallback) {
  if (value === undefined) return fallback;
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new HttpError(400, `Invalid ${field}`);
}

function parseOptionalString(value, field, maxLength) {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string" || value.length > maxLength) {
    throw new HttpError(400, `Invalid ${field}`);
  }
  return value;
}

function validateStoragePath(storagePath, userId) {
  const segments = storagePath.split("/");
  const segmentPattern = /^[\p{L}\p{N}._-]+$/u;
  if (
    storagePath.length > 500 ||
    segments.length < 2 ||
    segments[0] !== userId ||
    segments.some(
      (segment) =>
        !segment || segment === "." || segment === ".." || !segmentPattern.test(segment)
    )
  ) {
    throw new HttpError(403, "Forbidden storagePath");
  }
}

let activeRenders = 0;
const rateLimitByUser = new Map();

function checkRateLimit(userId) {
  const now = Date.now();
  const recent = (rateLimitByUser.get(userId) || []).filter(
    (timestamp) => now - timestamp < RATE_LIMIT_WINDOW_MS
  );
  if (recent.length >= RATE_LIMIT_MAX) {
    rateLimitByUser.set(userId, recent);
    throw new HttpError(429, "Too many render requests");
  }
  recent.push(now);
  rateLimitByUser.set(userId, recent);
  if (rateLimitByUser.size > 10_000) {
    for (const [key, timestamps] of rateLimitByUser) {
      if (!timestamps.some((timestamp) => now - timestamp < RATE_LIMIT_WINDOW_MS)) {
        rateLimitByUser.delete(key);
      }
    }
  }
}

app.post("/api/render", async (req, res) => {
  let workDir;
  let slotAcquired = false;
  const wantsStream = String(req.headers.accept || "").includes("text/event-stream");
  let streamStarted = false;
  const sendEvent = (obj) => {
    if (!wantsStream) return;
    if (!streamStarted) {
      streamStarted = true;
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
      });
    }
    res.write(`data: ${JSON.stringify(obj)}\n\n`);
  };
  try {
    const authHeader = req.headers.authorization || "";
    const token =
      typeof authHeader === "string" && authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : "";
    if (!token || token.length > 8192) {
      throw new HttpError(401, "Missing Bearer token");
    }

    let user;
    try {
      const { data: userData, error: authErr } = await authClient.auth.getUser(token);
      if (authErr || !userData?.user) throw new HttpError(401, "Invalid session");
      user = userData.user;
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(503, "Authentication service unavailable");
    }

    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
      throw new HttpError(400, "Invalid request body");
    }

    const sourceUrl = parseOptionalString(req.body.sourceUrl, "sourceUrl", 4096);
    const storagePath = parseOptionalString(req.body.storagePath, "storagePath", 500);
    const trimStart = parseNumber(req.body.trimStart, "trimStart", 0);
    const trimEnd = parseNumber(req.body.trimEnd, "trimEnd", 0);
    const speed = parseNumber(req.body.speed, "speed", 1);
    const muted = parseBoolean(req.body.muted, "muted", false);
    const flipped = parseBoolean(req.body.flipped, "flipped", false);
    const panXRaw = parseNumber(req.body.panX, "panX", 0);
    const rotation = parseNumber(req.body.rotation, "rotation", 0);
    const ratio = req.body.ratio === undefined ? "original" : req.body.ratio;
    const filter = req.body.filter === undefined ? "none" : req.body.filter;
    const quality = req.body.quality === undefined ? "platform" : req.body.quality;
    const filename =
      req.body.filename === undefined ? "a-studio-export.mp4" : req.body.filename;

    if (trimStart < 0 || trimStart > 86_400 || trimEnd < 0 || trimEnd > 86_400) {
      throw new HttpError(400, "Invalid trim range");
    }
    if (trimEnd > 0 && trimEnd <= trimStart) {
      throw new HttpError(400, "Invalid trim range");
    }
    if (![0.5, 1, 1.5, 2].includes(speed)) throw new HttpError(400, "Invalid speed");
    if (![0, 90, 180, 270].includes(rotation)) {
      throw new HttpError(400, "Invalid rotation");
    }
    if (!["original", "9/16", "1/1", "16/9"].includes(ratio)) {
      throw new HttpError(400, "Invalid ratio");
    }
    if (filter !== "none" && !FILTER_PRESETS.has(filter)) {
      throw new HttpError(400, "Invalid filter");
    }
    if (!QUALITY_PRESETS.has(quality)) {
      throw new HttpError(400, "Invalid quality");
    }
    if (typeof filename !== "string" || filename.length > 200) {
      throw new HttpError(400, "Invalid filename");
    }
    const panX = Math.max(-100, Math.min(100, panXRaw));

    // حدود المجاني والمدفوع تُفرض في الخادم، لا الواجهة فقط.
    const { data: profile } = await adminClient
      .from("profiles").select("plan").eq("user_id", user.id).maybeSingle();
    const plan = profile?.plan === "pro" ? "pro" : "free";
    const dailyLimit = plan === "pro" ? 50 : 3;
    if (plan === "free" && !["720-med", "480-light"].includes(quality)) {
      throw new HttpError(402, "Free plan cloud rendering is up to 720p. Pro unlocks platform quality 1080p and 4K.");
    }
    const today = new Date().toISOString().slice(0, 10);
    const { data: usage } = await adminClient
      .from("render_usage").select("count").eq("user_id", user.id).eq("day", today).maybeSingle();
    if ((usage?.count || 0) >= dailyLimit) {
      throw new HttpError(429, plan === "pro" ? "Daily Pro render limit reached" : "Daily free cloud render limit reached (3). Pro unlocks more.");
    }

    // حماية التخزين المجاني: حذف مقاطع المستخدم القديمة تلقائيًا.
    try {
      const retentionDays = plan === "pro" ? 90 : 30;
      const cutoff = new Date(Date.now() - retentionDays * 86400000).toISOString();
      const { data: oldClips } = await adminClient.from("clips")
        .select("id,storage_path").eq("user_id", user.id).lt("created_at", cutoff).limit(50);
      if (oldClips?.length) {
        await adminClient.storage.from(CLIPS_BUCKET).remove(oldClips.map((c) => c.storage_path).filter(Boolean));
        await adminClient.from("clips").delete().in("id", oldClips.map((c) => c.id));
      }
    } catch { /* التنظيف لا يوقف التصيير */ }

    checkRateLimit(user.id);
    if (activeRenders >= MAX_CONCURRENT_RENDERS) {
      throw new HttpError(429, "Worker is busy; try again shortly");
    }
    activeRenders += 1;
    slotAcquired = true;

    let inputUrl = sourceUrl;
    if (storagePath) validateStoragePath(storagePath, user.id);
    if (!inputUrl && storagePath) {
      const { data: signed, error: signErr } = await adminClient.storage
        .from(CLIPS_BUCKET)
        .createSignedUrl(storagePath, 120);
      if (signErr || !signed?.signedUrl) {
        throw new HttpError(400, "Cannot sign source storagePath");
      }
      inputUrl = signed.signedUrl;
    }
    if (!inputUrl) throw new HttpError(400, "sourceUrl or storagePath required");

    const jobId = crypto.randomUUID();
    workDir = path.join(os.tmpdir(), `a-studio-${jobId}`);
    const inputPath = path.join(workDir, "input.bin");
    const outputPath = path.join(workDir, "output.mp4");
    await fsp.mkdir(workDir, { recursive: true, mode: 0o700 });
    sendEvent({ type: "progress", percent: 5, stage: "downloading" });
    await downloadToFile(inputUrl, inputPath);
    const srcDuration = await probeDurationSeconds(inputPath);
    const effDuration = srcDuration
      ? ((trimEnd > trimStart ? Math.min(trimEnd, srcDuration) - trimStart : srcDuration - trimStart) / speed)
      : null;

    const args = [];
    if (trimStart > 0) args.push("-ss", String(trimStart));
    if (trimEnd > trimStart) args.push("-to", String(trimEnd));
    // Input file only: embedded playlist/concat references cannot reach the
    // network or arbitrary local files through FFmpeg protocols.
    args.push("-protocol_whitelist", "file", "-i", inputPath);

    const vf = buildFilterGraph({ ratio, filterName: filter, panX, rotation, flipped, quality });
    const finalVf = speed !== 1 ? `${vf},setpts=${(1 / speed).toFixed(4)}*PTS` : vf;
    args.push("-progress", "pipe:1", "-vf", finalVf);

    if (muted) {
      args.push("-an");
    } else {
      const loud = "loudnorm=I=-14:TP=-1.5:LRA=11,aresample=48000";
      const af = speed !== 1 ? `atempo=${speed},${loud}` : loud;
      args.push("-af", af, "-c:a", "aac", "-b:a", QUALITY_PRESETS.get(quality).audio, "-ar", "48000");
    }

    const qp = QUALITY_PRESETS.get(quality);
    // مقطع قصير: ترميز أجود بنفس الوقت تقريبًا؛ طويل: سرعة أولًا.
    const x264Preset = qp.x264Preset || "superfast";
    args.push(
      "-threads", String(FFMPEG_THREADS),
      "-c:v", "libx264",
      "-profile:v", "high",
      "-preset", x264Preset,
      "-crf", String(qp.crf),
      "-maxrate", qp.maxrate,
      "-bufsize", qp.bufsize,
      "-movflags", "+faststart",
      outputPath
    );
    sendEvent({ type: "progress", percent: 10, stage: "rendering" });
    await runFfmpeg(args, (outSeconds) => {
      if (effDuration && effDuration > 0) {
        const pct = Math.min(95, 10 + Math.round((outSeconds / effDuration) * 85));
        sendEvent({ type: "progress", percent: pct, stage: "rendering" });
      }
    });
    sendEvent({ type: "progress", percent: 97, stage: "saving" });

    const outputStat = await fsp.stat(outputPath);
    if (outputStat.size === 0) throw new Error("FFmpeg produced an empty file");
    if (outputStat.size > MAX_OUTPUT_BYTES) {
      throw new HttpError(413, "Rendered file is too large");
    }

    const baseName = filename
      .replace(/[^\w.-]/g, "_")
      .replace(/\.\w+$/, "")
      .replace(/^\.+/, "")
      .slice(0, 120);
    const safeName = `${baseName || "a-studio-export"}.mp4`;
    const outStoragePath = `${user.id}/${Date.now()}-${crypto.randomUUID()}-${safeName}`;
    const outBuffer = await fsp.readFile(outputPath);

    const { error: upErr } = await adminClient.storage
      .from(CLIPS_BUCKET)
      .upload(outStoragePath, outBuffer, { contentType: "video/mp4", upsert: false });
    if (upErr) throw upErr;

    let clipRow;
    try {
      const { data, error: dbErr } = await adminClient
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
      clipRow = data;
    } catch (err) {
      const { error: removeErr } = await adminClient.storage
        .from(CLIPS_BUCKET)
        .remove([outStoragePath]);
      if (removeErr) {
        console.error(`[${req.requestId}] orphan cleanup failed: ${redact(removeErr)}`);
      }
      throw err;
    }

    await adminClient.from("render_usage").upsert(
      { user_id: user.id, day: today, count: (usage?.count || 0) + 1 },
      { onConflict: "user_id,day" }
    );

    const { data: signedOut, error: signedOutErr } = await adminClient.storage
      .from(CLIPS_BUCKET)
      .createSignedUrl(outStoragePath, 3600);
    if (signedOutErr || !signedOut?.signedUrl) {
      // Do not report success with an empty URL; roll back row and file.
      await adminClient.from("clips").delete().eq("id", clipRow.id);
      await adminClient.storage.from(CLIPS_BUCKET).remove([outStoragePath]);
      throw new Error("Could not create signed output URL");
    }

    const clipPayload = {
      clip: {
        id: clipRow.id,
        storagePath: outStoragePath,
        isCloud: true,
        blob: null,
        url: signedOut.signedUrl,
        filename: clipRow.filename,
        sourceLabel: clipRow.source_label,
        timestamp: new Date(clipRow.created_at || Date.now()).getTime(),
      },
    };
    if (wantsStream) {
      sendEvent({ type: "done", percent: 100, ...clipPayload });
      return res.end();
    }
    return res.json(clipPayload);
  } catch (err) {
    const status = err instanceof HttpError ? err.status : 500;
    const message = err instanceof HttpError ? err.publicMessage : "Render failed";
    console.error(`[${req.requestId}] ${redact(err)}`);
    if (err?.ffmpegStderr) {
      console.error(`[${req.requestId}] ffmpeg: ${redact(err.ffmpegStderr)}`);
    }
    if (wantsStream) {
      sendEvent({ type: "error", error: message, status, requestId: req.requestId });
      return res.end();
    }
    if (!res.headersSent) {
      return res.status(status).json({ error: message, requestId: req.requestId });
    }
    return undefined;
  } finally {
    if (slotAcquired) activeRenders -= 1;
    if (workDir) {
      await fsp.rm(workDir, { recursive: true, force: true }).catch(() => {});
    }
  }
});

app.use((_req, res) => res.status(404).json({ error: "Not found" }));

// JSON body-parser errors and any other Express errors stay generic.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, _next) => {
  console.error(`[${req.requestId || "no-request-id"}] ${redact(err)}`);
  if (!res.headersSent) {
    res.status(err?.type === "entity.too.large" ? 413 : 400).json({
      error: "Invalid request",
      requestId: req.requestId,
    });
  }
});

const server = app.listen(PORT, () => {
  console.log(`FFmpeg worker listening on :${PORT}`);
});
server.headersTimeout = 15_000;
server.requestTimeout = Math.max(DOWNLOAD_TIMEOUT_MS, FFMPEG_TIMEOUT_MS) + 60_000;

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}; shutting down.`);
  for (const proc of activeFfmpeg) proc.kill("SIGTERM");
  server.close(() => process.exit(0));
  setTimeout(() => {
    for (const proc of activeFfmpeg) proc.kill("SIGKILL");
    process.exit(1);
  }, 10_000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
