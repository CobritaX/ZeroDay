const path = require("path");
const fs = require("fs");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const geoip = require("geoip-lite");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";
const forceHttps = process.env.FORCE_HTTPS === "true";
const enableHsts = process.env.HSTS === "true" || isProduction;

if (process.env.TRUST_PROXY === "true") {
  app.set("trust proxy", 1);
}

app.disable("x-powered-by");

if (forceHttps) {
  app.use((req, res, next) => {
    if (req.secure) return next();
    const host = req.headers.host;
    if (!host) return res.status(400).end();
    return res.redirect(301, `https://${host}${req.originalUrl}`);
  });
}

app.use(
  helmet({
    crossOriginEmbedderPolicy: false,
    hsts: false,
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        styleSrc: ["'self'", "https://fonts.googleapis.com"],
        scriptSrc: ["'self'"],
        imgSrc: ["'self'", "data:"],
        mediaSrc: ["'self'"],
        frameSrc: ["https://tenor.com"],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'self'"]
      }
    }
  })
);

if (enableHsts) {
  app.use(
    helmet.hsts({
      maxAge: 15552000,
      includeSubDomains: true,
      preload: true
    })
  );
}

app.use((req, res, next) => {
  res.setHeader(
    "Permissions-Policy",
    "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
  );
  next();
});

app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

const rootDir = __dirname;
const publicSiteUrl = process.env.PUBLIC_SITE_URL || "";

app.get("/favicon.ico", (req, res) => {
  res.status(204).end();
});

const allowedOrigins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const corsForApi = (req, res, next) => {
  if (allowedOrigins.length === 0) return next();
  const origin = req.headers.origin;
  if (!origin || !allowedOrigins.includes(origin)) return next();
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Max-Age", "600");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  return next();
};

const globalLimit = Number(process.env.GLOBAL_LIMIT || "300");
const globalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number.isFinite(globalLimit) ? globalLimit : 300,
  standardHeaders: true,
  legacyHeaders: false
});

app.use(globalLimiter);

app.use("/api", corsForApi);

app.get("/", (req, res) => {
  if (publicSiteUrl) {
    return res.redirect(302, publicSiteUrl);
  }
  res.sendFile(path.join(rootDir, "index.html"));
});

app.get("/styles.css", (req, res) => {
  res.sendFile(path.join(rootDir, "styles.css"));
});

app.get("/app.js", (req, res) => {
  res.sendFile(path.join(rootDir, "app.js"));
});

app.use(
  "/audio",
  express.static(path.join(rootDir, "audio"), {
    dotfiles: "deny",
    fallthrough: false,
    maxAge: "7d"
  })
);

const clickLimit = Number(process.env.CLICK_LIMIT || "120");
const clickLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number.isFinite(clickLimit) ? clickLimit : 120,
  standardHeaders: true,
  legacyHeaders: false
});

const logIps = process.env.LOG_IPS !== "false";
const anonymizeIps = process.env.ANONYMIZE_IP === "true";
const geoLookup = process.env.GEO_LOOKUP !== "false";
const logToFile = process.env.CLICK_LOG === "file";
const clickLogPath = path.join(rootDir, "clicks.log");

const normalizeIp = (ip) => {
  if (!ip) return "";
  if (ip.startsWith("::ffff:")) return ip.slice(7);
  if (ip === "::1") return "127.0.0.1";
  return ip;
};

const maskIp = (ip) => {
  if (!ip) return "";
  if (ip.includes(":")) {
    const parts = ip.split(":");
    return `${parts.slice(0, 3).join(":")}::`;
  }
  return ip.replace(/\.\d+$/, ".0");
};

const getRawClientIp = (req) => {
  const ip = req.ip || req.connection?.remoteAddress || "";
  return normalizeIp(ip);
};

const getClientIp = (req) => {
  const ip = getRawClientIp(req);
  return anonymizeIps ? maskIp(ip) : ip;
};

const getGeo = (ip) => {
  if (!geoLookup || !ip) return null;
  const lookup = geoip.lookup(ip);
  if (!lookup) return null;
  return {
    country: lookup.country || "",
    region: lookup.region || "",
    city: lookup.city || ""
  };
};

const logClick = (payload) => {
  if (!logIps) return;
  const line = JSON.stringify(payload);
  if (logToFile) {
    fs.appendFile(clickLogPath, `${line}\n`, (err) => {
      if (err) {
        console.error("No se pudo escribir clicks.log", err);
      }
    });
    return;
  }
  console.log(line);
};

app.post("/api/click", clickLimiter, (req, res) => {
  const event =
    typeof req.body?.event === "string" ? req.body.event.trim() : "click";

  if (event.length === 0 || event.length > 64) {
    return res.status(400).json({ ok: false });
  }

  const rawIp = getRawClientIp(req);
  const geo = getGeo(rawIp);

  logClick({
    ts: new Date().toISOString(),
    ip: anonymizeIps ? maskIp(rawIp) : rawIp,
    ua: req.get("user-agent") || "",
    event,
    geo
  });

  return res.status(204).end();
});

app.get("/healthz", (req, res) => {
  res.status(200).json({ ok: true });
});

app.use((req, res) => {
  res.status(404).json({ error: "Not found" });
});

app.use((err, req, res, next) => {
  const status = err.status || err.statusCode;
  if (status === 404 || err.code === "ENOENT") {
    return res.status(404).json({ error: "Not found" });
  }
  console.error("Error inesperado", err);
  return res.status(500).json({ error: "Server error" });
});

app.listen(PORT, () => {
  console.log(`Servidor activo en http://localhost:${PORT}`);
});
