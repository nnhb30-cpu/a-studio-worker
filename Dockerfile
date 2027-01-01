FROM node:22-alpine

RUN apk add --no-cache ffmpeg

ENV NODE_ENV=production
WORKDIR /app
COPY --chown=node:node package*.json ./
RUN if [ -f package-lock.json ]; then \
      npm ci --omit=dev --ignore-scripts; \
    else \
      npm install --omit=dev --ignore-scripts; \
    fi \
    && npm cache clean --force
COPY --chown=node:node server.js ./

ENV PORT=8080
EXPOSE 8080
USER node
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/health" || exit 1
CMD ["node", "server.js"]
