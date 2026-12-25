// GLOBAL JOB account system — Vercel serverless API.
// Storage: private Vercel Blob store, one JSON record per object:
//   users/<id>.json, index/username/<lower>.json, index/email/<lower>.json,
//   sessions/<sha256hex>.json, applications/<id>.json, payments/<id>.json
// Passwords PBKDF2-HMAC-SHA256 (100k iterations, per-user salt).
// Session cookie HttpOnly; Secure; SameSite=Lax; only token hash stored.
import { put, get, list, del } from "@vercel/blob";
import crypto from "node:crypto";

export const CATEGORIES = [
  "Data Entry Operator", "Handwriting Work", "Content Writing",
  "Video Recording", "Photo Collection", "Image Categorization",
  "PDF to Word Typing", "Copy-Paste Work", "Product Listing Assistant",
  "Online Research Assistant", "Audio Recording", "Document Formatting",
  "Basic Translation", "Survey Assistant", "Spreadsheet Entry",
  "Social Media Content Assistant", "Question and Answer Writing",
  "Handwritten Document Digitization", "Website Information Collection",
  "Product Photo Assistant",
];
const APPLICATION_STATUSES = [
  "Pending", "Under Review", "Approved", "Rejected", "Work Assigned",
  "Work Submitted", "Work Completed", "Payment Processed",
];
const PAYMENT_STATUSES = ["Pending Verification", "Verified", "Rejected"];
const PLANS = {
  india: { label: "India", amount: "INR 500" },
  usa: { label: "United States", amount: "USD 1.13" },
};
const PBKDF2_ITERATIONS = 100000;
const SESSION_DAYS = 30;
const MAX_PHOTO_CHARS = 420000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// ---------- storage ----------
const memory = new Map(); // local tests only (GJ_LOCAL_DB=1)
const useMemory = () => process.env.GJ_LOCAL_DB === "1";

async function readRecord(path) {
  if (useMemory()) {
    const v = memory.get(path);
    return v ? JSON.parse(v) : null;
  }
  const result = await get(path, { access: "private", useCache: false });
  if (!result || result.statusCode !== 200 || !result.stream) return null;
  const text = await new Response(result.stream).text();
  try { return JSON.parse(text); } catch { return null; }
}
async function writeRecord(path, obj, { overwrite = true } = {}) {
  const body = JSON.stringify(obj);
  if (useMemory()) {
    if (!overwrite && memory.has(path)) throw new Error("already exists");
    memory.set(path, body);
    return;
  }
  await put(path, body, {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: overwrite,
    contentType: "application/json",
    cacheControlMaxAge: 0,
  });
}
async function deleteRecords(paths) {
  const targets = paths.filter(Boolean);
  if (!targets.length) return;
  if (useMemory()) { for (const p of targets) memory.delete(p); return; }
  await del(targets);
}
async function listRecords(prefix) {
  if (useMemory()) {
    return [...memory.keys()].filter((k) => k.startsWith(prefix))
      .map((k) => JSON.parse(memory.get(k)));
  }
  const out = [];
  let cursor;
  do {
    const page = await list({ prefix, limit: 1000, cursor });
    const records = await Promise.all(
      page.blobs.map((b) => readRecord(b.pathname)));
    out.push(...records.filter(Boolean));
    cursor = page.hasMore ? page.cursor : undefined;
  } while (cursor);
  return out;
}

// ---------- crypto ----------
function hashPassword(password, saltB64, iterations = PBKDF2_ITERATIONS) {
  const salt = saltB64 ? Buffer.from(saltB64, "base64") : crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
  return { hash: hash.toString("base64"), salt: salt.toString("base64"), iterations };
}
function verifyPassword(password, saltB64, expectedHashB64, iterations) {
  const { hash } = hashPassword(password, saltB64, iterations || PBKDF2_ITERATIONS);
  const a = Buffer.from(hash), b = Buffer.from(String(expectedHashB64 || ""));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const hashToken = (token) =>
  crypto.createHash("sha256").update(token).digest("hex");

// ---------- helpers ----------
const nowIso = () => new Date().toISOString();
function isAdminUser(row) {
  if (!row) return false;
  if (row.is_admin === 1 || row.is_admin === true) return true;
  const adminName = String(process.env.GLOBAL_JOB_ADMIN_USERNAME || "")
    .trim().toLowerCase();
  return !!adminName && row.username_lower === adminName;
}
function publicUser(row) {
  if (!row) return null;
  return {
    id: row.id, full_name: row.full_name, username: row.username,
    email: row.email, phone: row.phone, country: row.country,
    state: row.state, city: row.city,
    preferred_language: row.preferred_language,
    photo_data: row.photo_data || null,
    is_admin: isAdminUser(row),
    created_at: row.created_at,
  };
}
function validateRegistration(b) {
  if (!b || typeof b !== "object") return "Please fill in all required fields.";
  if (!String(b.full_name || "").trim()) return "Please enter your full name.";
  if (!/^[A-Za-z0-9_]{3,30}$/.test(String(b.username || "").trim()))
    return "Username must be 3-30 letters, numbers or underscores.";
  if (!EMAIL_RE.test(String(b.email || "").trim()))
    return "Please enter a valid email address.";
  if (!/^\+?\d{7,15}$/.test(String(b.phone || "").replace(/[\s()-]/g, "")))
    return "Please enter a valid phone number.";
  if (!String(b.country || "").trim()) return "Please enter your country.";
  if (String(b.password || "").length < 8)
    return "Password must be at least 8 characters.";
  if (b.password !== b.confirm_password) return "Passwords do not match.";
  return null;
}
function validatePhoto(data) {
  if (data === null || data === undefined || data === "") return null;
  if (typeof data !== "string") return "Invalid photo.";
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(data))
    return "Photo must be a JPG, PNG or WebP image.";
  if (data.length > MAX_PHOTO_CHARS)
    return "Photo is too large. Please use a smaller photo.";
  return null;
}
const userPath = (id) => `users/${id}.json`;
const usernameIndex = (lower) => `index/username/${lower}.json`;
const emailIndex = (lower) =>
  `index/email/${Buffer.from(lower).toString("base64url")}.json`;

async function userByUsername(lower) {
  const idx = await readRecord(usernameIndex(lower));
  return idx ? readRecord(userPath(idx.id)) : null;
}
async function createSession(userId) {
  const token = crypto.randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await writeRecord(`sessions/${hashToken(token)}.json`,
    { user_id: userId, expires_at: expires, created_at: nowIso() });
  return token;
}
const sessionCookie = (token) =>
  `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}`;
const clearCookie =
  "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

function getSessionToken(req) {
  for (const part of String(req.headers.cookie || "").split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "session") return rest.join("=");
  }
  return null;
}
async function currentUser(req) {
  const token = getSessionToken(req);
  if (!token) return null;
  const session = await readRecord(`sessions/${hashToken(token)}.json`);
  if (!session || session.expires_at <= nowIso()) return null;
  return readRecord(userPath(session.user_id));
}
async function deleteUserSessions(userId) {
  if (useMemory()) {
    for (const [k, v] of memory)
      if (k.startsWith("sessions/") && JSON.parse(v).user_id === userId)
        memory.delete(k);
    return;
  }
  const page = await list({ prefix: "sessions/", limit: 1000 });
  const mine = [];
  await Promise.all(page.blobs.map(async (b) => {
    const s = await readRecord(b.pathname);
    if (s && s.user_id === userId) mine.push(b.pathname);
  }));
  await deleteRecords(mine);
}

// ---------- handlers (return {status, body, cookie?}) ----------
const err = (message, status = 400) => ({ status, body: { error: message } });

async function handleRegister(b) {
  const problem = validateRegistration(b);
  if (problem) return err(problem);
  const username = String(b.username).trim();
  const email = String(b.email).trim();
  const usernameLower = username.toLowerCase();
  const emailLower = email.toLowerCase();
  if (await readRecord(usernameIndex(usernameLower)))
    return err("This username is already taken. Please choose another.", 409);
  if (await readRecord(emailIndex(emailLower)))
    return err("An account with this email already exists. Please log in.", 409);
  const id = crypto.randomUUID();
  const { hash, salt, iterations } = hashPassword(String(b.password), null);
  const row = {
    id, full_name: String(b.full_name).trim(), username,
    username_lower: usernameLower, email, email_lower: emailLower,
    phone: String(b.phone).trim(), country: String(b.country).trim(),
    state: String(b.state || "").trim(), city: String(b.city || "").trim(),
    preferred_language:
      String(b.preferred_language || "English").trim() || "English",
    password_hash: hash, password_salt: salt, password_iterations: iterations,
    photo_data: null, is_admin: 0, created_at: nowIso(), updated_at: nowIso(),
  };
  try {
    await writeRecord(usernameIndex(usernameLower), { id }, { overwrite: false });
    try {
      await writeRecord(emailIndex(emailLower), { id }, { overwrite: false });
    } catch (e) {
      await deleteRecords([usernameIndex(usernameLower)]);
      throw e;
    }
    await writeRecord(userPath(id), row);
  } catch {
    return err("This username or email is already registered.", 409);
  }
  const token = await createSession(id);
  return { status: 201, cookie: sessionCookie(token),
    body: { user: publicUser(row), next: "application" } };
}

async function handleLogin(b) {
  const username = String(b.username || "").trim().toLowerCase();
  const row = username ? await userByUsername(username) : null;
  const ok = row && verifyPassword(String(b.password || ""),
    row.password_salt, row.password_hash, row.password_iterations);
  if (!ok) return err("Invalid username or password.", 401);
  const token = await createSession(row.id);
  return { status: 200, cookie: sessionCookie(token),
    body: { user: publicUser(row) } };
}

async function handleLogout(req) {
  const token = getSessionToken(req);
  if (token) await deleteRecords([`sessions/${hashToken(token)}.json`]);
  return { status: 200, cookie: clearCookie, body: { ok: true } };
}

async function handleUpdateProfile(me, b) {
  const fullName = String(b.full_name ?? me.full_name).trim();
  const email = String(b.email ?? me.email).trim();
  const phone = String(b.phone ?? me.phone).trim();
  const country = String(b.country ?? me.country).trim();
  const state = String(b.state ?? me.state).trim();
  const city = String(b.city ?? me.city).trim();
  const language =
    String(b.preferred_language ?? me.preferred_language).trim() || "English";
  if (!fullName) return err("Please enter your full name.");
  if (!EMAIL_RE.test(email)) return err("Please enter a valid email address.");
  if (!/^\+?\d{7,15}$/.test(phone.replace(/[\s()-]/g, "")))
    return err("Please enter a valid phone number.");
  if (!country) return err("Please enter your country.");
  const photoProblem = validatePhoto(b.photo_data);
  if (photoProblem) return err(photoProblem);
  const emailLower = email.toLowerCase();
  if (emailLower !== me.email_lower) {
    const dupe = await readRecord(emailIndex(emailLower));
    if (dupe && dupe.id !== me.id)
      return err("This email is already used by another account.", 409);
    try {
      await writeRecord(emailIndex(emailLower), { id: me.id },
        { overwrite: false });
    } catch {
      return err("This email is already used by another account.", 409);
    }
    await deleteRecords([emailIndex(me.email_lower)]);
  }
  const row = { ...me, full_name: fullName, email, email_lower: emailLower,
    phone, country, state, city, preferred_language: language,
    photo_data: b.photo_data === undefined ? me.photo_data
      : (b.photo_data || null),
    updated_at: nowIso() };
  await writeRecord(userPath(me.id), row);
  return { status: 200, body: { user: publicUser(row) } };
}

async function handleChangePassword(me, b) {
  if (!verifyPassword(String(b.current_password || ""), me.password_salt,
      me.password_hash, me.password_iterations))
    return err("Current password is incorrect.", 401);
  if (String(b.new_password || "").length < 8)
    return err("New password must be at least 8 characters.");
  if (b.new_password !== b.confirm_password)
    return err("Passwords do not match.");
  const { hash, salt, iterations } = hashPassword(String(b.new_password), null);
  await writeRecord(userPath(me.id), { ...me, password_hash: hash,
    password_salt: salt, password_iterations: iterations,
    updated_at: nowIso() });
  await deleteUserSessions(me.id);
  const token = await createSession(me.id);
  return { status: 200, cookie: sessionCookie(token), body: { ok: true } };
}

async function handleApply(me, b) {
  const category = String(b.category || "").trim();
  if (!CATEGORIES.includes(category))
    return err("Please choose a valid job category.");
  const row = { id: crypto.randomUUID(), user_id: me.id, category,
    experience: String(b.experience || "").trim().slice(0, 500),
    equipment: String(b.equipment || "").trim().slice(0, 500),
    message: String(b.message || "").trim().slice(0, 2000),
    status: "Pending", created_at: nowIso(), updated_at: nowIso() };
  await writeRecord(`applications/${row.id}.json`, row);
  return { status: 201, body: { application: row } };
}

async function handleSubmitPayment(me, b) {
  const plan = PLANS[String(b.plan || "")];
  if (!plan) return err("Please choose India or United States.");
  const reference = String(b.reference || "").trim();
  if (reference.length < 4 || reference.length > 80)
    return err("Please enter your payment transaction reference number.");
  const row = { id: crypto.randomUUID(), user_id: me.id, plan: plan.label,
    amount_label: plan.amount, reference, status: "Pending Verification",
    created_at: nowIso(), updated_at: nowIso() };
  await writeRecord(`payments/${row.id}.json`, row);
  return { status: 201, body: { payment: row } };
}

async function handleContact(b) {
  const name = String(b.name || "").trim().slice(0, 120);
  const email = String(b.email || "").trim().slice(0, 200);
  const subject = String(b.subject || "").trim().slice(0, 200);
  const message = String(b.message || "").trim().slice(0, 3000);
  if (!name) return err("Please enter your name.");
  if (!EMAIL_RE.test(email)) return err("Please enter a valid email address.");
  if (!subject) return err("Please enter a subject.");
  if (message.length < 5) return err("Please write your message.");
  const row = { id: crypto.randomUUID(), name, email, subject, message,
    created_at: nowIso() };
  await writeRecord(`contacts/${row.id}.json`, row);
  return { status: 201, body: { ok: true } };
}

const byNewest = (a, b) => String(b.created_at).localeCompare(String(a.created_at));

async function adminJoined(prefix) {
  const [records, users] = await Promise.all([
    listRecords(prefix), listRecords("users/")]);
  const byId = new Map(users.map((u) => [u.id, u]));
  return records.sort(byNewest).map((r) => {
    const u = byId.get(r.user_id) || {};
    return { ...r, username: u.username, full_name: u.full_name,
      email: u.email, phone: u.phone };
  });
}

async function handleAdminStatus(prefix, id, b, allowed, notFound) {
  if (!allowed.includes(b.status)) return err("Invalid status.");
  const path = `${prefix}${id}.json`;
  const row = await readRecord(path);
  if (!row) return err(notFound, 404);
  await writeRecord(path, { ...row, status: b.status, updated_at: nowIso() });
  return { status: 200, body: { ok: true, status: b.status } };
}

async function handleDeleteMe(me, b) {
  if (!verifyPassword(String(b.password || ""), me.password_salt,
      me.password_hash, me.password_iterations))
    return err("Password is incorrect.", 401);
  const [apps, pays] = await Promise.all([
    listRecords("applications/"), listRecords("payments/")]);
  await deleteUserSessions(me.id);
  await deleteRecords([
    ...apps.filter((a) => a.user_id === me.id)
      .map((a) => `applications/${a.id}.json`),
    ...pays.filter((p) => p.user_id === me.id)
      .map((p) => `payments/${p.id}.json`),
    usernameIndex(me.username_lower), emailIndex(me.email_lower),
    userPath(me.id),
  ]);
  return { status: 200, cookie: clearCookie, body: { ok: true } };
}

// ---------- router ----------
async function route(req, path, b) {
  const method = req.method;
  if (path === "/api/register" && method === "POST") return handleRegister(b);
  if (path === "/api/login" && method === "POST") return handleLogin(b);
  if (path === "/api/logout" && method === "POST") return handleLogout(req);
  if (path === "/api/contact" && method === "POST") return handleContact(b);
  const me = await currentUser(req);
  if (path === "/api/me" && method === "GET")
    return me ? { status: 200, body: { user: publicUser(me) } }
              : err("Please log in first.", 401);
  if (!me) return err("Please log in first.", 401);
  if (path === "/api/profile" && method === "POST")
    return handleUpdateProfile(me, b);
  if (path === "/api/change-password" && method === "POST")
    return handleChangePassword(me, b);
  if (path === "/api/delete-account" && method === "POST")
    return handleDeleteMe(me, b);
  if (path === "/api/applications" && method === "POST")
    return handleApply(me, b);
  if (path === "/api/my/applications" && method === "GET") {
    const all = await listRecords("applications/");
    return { status: 200, body: { applications:
      all.filter((a) => a.user_id === me.id).sort(byNewest) } };
  }
  if (path === "/api/payments" && method === "POST")
    return handleSubmitPayment(me, b);
  if (path === "/api/my/payments" && method === "GET") {
    const all = await listRecords("payments/");
    return { status: 200, body: { payments:
      all.filter((p) => p.user_id === me.id).sort(byNewest) } };
  }
  if (path.startsWith("/api/admin/")) {
    if (!isAdminUser(me)) return err("Admin access only.", 403);
    if (path === "/api/admin/users" && method === "GET") {
      const users = (await listRecords("users/")).sort(byNewest).map((u) => ({
        id: u.id, full_name: u.full_name, username: u.username,
        email: u.email, phone: u.phone, country: u.country, state: u.state,
        city: u.city, preferred_language: u.preferred_language,
        is_admin: isAdminUser(u) ? 1 : 0, created_at: u.created_at }));
      return { status: 200, body: { users } };
    }
    if (path === "/api/admin/applications" && method === "GET")
      return { status: 200, body: { applications:
        await adminJoined("applications/") } };
    if (path === "/api/admin/payments" && method === "GET")
      return { status: 200, body: { payments:
        await adminJoined("payments/") } };
    if (path === "/api/admin/contacts" && method === "GET") {
      const contacts = (await listRecords("contacts/")).sort(byNewest);
      return { status: 200, body: { contacts } };
    }
    let m = path.match(/^\/api\/admin\/applications\/([\w-]+)\/status$/);
    if (m && method === "PATCH")
      return handleAdminStatus("applications/", m[1], b,
        APPLICATION_STATUSES, "Application not found.");
    m = path.match(/^\/api\/admin\/payments\/([\w-]+)\/status$/);
    if (m && method === "PATCH")
      return handleAdminStatus("payments/", m[1], b,
        PAYMENT_STATUSES, "Payment record not found.");
  }
  return err("Not found.", 404);
}

export default async function handler(req, res) {
  try {
    const url = new URL(req.url, "https://localhost");
    const origin = req.headers.origin;
    if (req.method !== "GET" && origin) {
      let ok = false;
      try { ok = new URL(origin).host === req.headers.host; } catch {}
      if (!ok) {
        res.status(403).json({ error: "Invalid request origin." });
        return;
      }
    }
    let b = {};
    if (req.method !== "GET") {
      if (req.body && typeof req.body === "object") b = req.body;
      else if (typeof req.body === "string" && req.body) {
        try { b = JSON.parse(req.body); } catch { b = {}; }
      } else {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const text = Buffer.concat(chunks).toString("utf8");
        if (text) { try { b = JSON.parse(text); } catch { b = {}; } }
      }
    }
    const apiPath = url.searchParams.get("__path")
      ? "/api/" + url.searchParams.get("__path") : url.pathname;
    const { status, body, cookie } = await route(req, apiPath, b);
    if (cookie) res.setHeader("Set-Cookie", cookie);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.status(status).json(body);
  } catch (e) {
    console.error("api error", e && e.message);
    res.status(500).json({ error: "Server error. Please try again." });
  }
}
