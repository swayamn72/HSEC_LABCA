
// LAB ASSIGNMENT: JavaScript Security Features 

const { webcrypto } = require("crypto");
const crypto = webcrypto;

// FEATURE 1: XSS Prevention & Input Sanitization

function sanitizeInput(str) {
  if (typeof str !== "string") throw new TypeError("Input must be a string.");

  const escapeMap = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#x27;",
  };

  return str.replace(/[&<>"']/g, (char) => escapeMap[char]);
}

// FEATURE 2: Password Strength Validation

function validatePasswordStrength(password) {
  if (typeof password !== "string") throw new TypeError("Password must be a string.");

  const rules = [
    { test: password.length >= 12, message: "At least 12 characters long" },
    { test: /[A-Z]/.test(password), message: "Contains uppercase letter" },
    { test: /[a-z]/.test(password), message: "Contains lowercase letter" },
    { test: /[0-9]/.test(password), message: "Contains number" },
    { test: /[^A-Za-z0-9]/.test(password), message: "Contains special character" },
    { test: !/password|123456|qwerty|letmein/i.test(password), message: "No common patterns" },
  ];

  const passed = rules.filter(r => r.test);
  const failed = rules.filter(r => !r.test);

  const score = passed.length;
  const labels = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong"];

  return {
    score,
    strength: labels[score - 1] || "Very Weak",
    isAcceptable: score >= 5,
    passedRules: passed.map(r => r.message),
    failedRules: failed.map(r => r.message),
  };
}

// FEATURE 3: JWT-style Token Authentication 

const SECRET_KEY = "my-super-secret-key-2024";

function base64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64urlDecode(input) {
  input = input.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(input, "base64").toString();
}

// 🔐 Create HMAC SHA-256 signature
async function sign(data) {
  const key = await crypto.subtle.importKey(
    "raw",
    Buffer.from(SECRET_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("HMAC", key, Buffer.from(data));
  return base64url(Buffer.from(signature));
}

// 🔐 Verify signature
async function verifySignature(data, signature) {
  const expected = await sign(data);
  return expected === signature;
}

// Generate Token
async function generateToken(username, role = "user", expiresInMs = 3600000) {
  if (!username) throw new TypeError("Username required");

  const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));

  const payload = base64url(JSON.stringify({
    sub: username,
    role,
    iat: Date.now(),
    exp: Date.now() + expiresInMs,
  }));

  const signature = await sign(`${header}.${payload}`);

  return `${header}.${payload}.${signature}`;
}

// Verify Token
async function verifyToken(token) {
  try {
    const [header, payload, signature] = token.split(".");

    if (!header || !payload || !signature) {
      throw new Error("Invalid token structure");
    }

    const validSig = await verifySignature(`${header}.${payload}`, signature);
    if (!validSig) return { valid: false, reason: "Invalid signature" };

    const decoded = JSON.parse(base64urlDecode(payload));

    if (decoded.exp < Date.now()) {
      return { valid: false, reason: "Token expired" };
    }

    return {
      valid: true,
      user: decoded.sub,
      role: decoded.role,
      expiresAt: new Date(decoded.exp).toISOString(),
    };

  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

// FEATURE 4: Rate Limiting


function createRateLimiter(maxRequests = 5, windowMs = 10000) {
  const store = {};

  return function (clientId) {
    const now = Date.now();

    if (!store[clientId]) store[clientId] = [];

    store[clientId] = store[clientId].filter(t => now - t < windowMs);

    if (store[clientId].length >= maxRequests) {
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil((windowMs - (now - store[clientId][0])) / 1000),
      };
    }

    store[clientId].push(now);

    return {
      allowed: true,
      remaining: maxRequests - store[clientId].length,
    };
  };
}

// FEATURE 5: CSRF Protection

const csrfStore = {};

function generateCSRFToken(sessionId) {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);

  const token = Array.from(arr, b => b.toString(16).padStart(2, "0")).join("");
  csrfStore[sessionId] = token;

  return token;
}

function validateCSRFToken(sessionId, token) {
  const stored = csrfStore[sessionId];

  if (!stored) return { valid: false, reason: "No token for session" };
  if (stored !== token) return { valid: false, reason: "Token mismatch" };

  return { valid: true };
}


// EXPORTS

module.exports = {
  sanitizeInput,
  validatePasswordStrength,
  generateToken,
  verifyToken,
  createRateLimiter,
  generateCSRFToken,
  validateCSRFToken,
};