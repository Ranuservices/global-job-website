import { test } from "node:test";
import assert from "node:assert/strict";
import handler from "../api/index.js";

async function call(method, path, body, cookie) {
  const req = {
    method, url: path,
    headers: { host: "localhost", ...(cookie ? { cookie } : {}) },
    body: body ?? {},
  };
  let status, json, headers = {};
  const res = {
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    status(s) { status = s; return this; },
    json(j) { json = j; return this; },
  };
  await handler(req, res);
  const setCookie = headers["set-cookie"];
  return { status, json, cookie: setCookie ? setCookie.split(";")[0] : cookie,
    setCookie };
}
const reg = (u, e) => ({
  full_name: "Test User", username: u, email: e, phone: "+919999999999",
  country: "India", state: "Delhi", city: "Delhi",
  preferred_language: "English", password: "password123",
  confirm_password: "password123",
});

test("full flow: register, duplicate, apply, payment, profile, logout/login, delete", async () => {
  const r = await call("POST", "/api/register", reg("testuser1", "t1@example.com"));
  assert.equal(r.status, 201);
  assert.match(r.setCookie, /HttpOnly; Secure; SameSite=Lax/);
  const dup = await call("POST", "/api/register", reg("TestUser1", "x@example.com"));
  assert.equal(dup.status, 409);
  const me = await call("GET", "/api/me", null, r.cookie);
  assert.equal(me.json.user.username, "testuser1");
  const app = await call("POST", "/api/applications",
    { category: "Data Entry Operator", experience: "1 year" }, r.cookie);
  assert.equal(app.status, 201);
  assert.equal(app.json.application.status, "Pending");
  const pay = await call("POST", "/api/payments",
    { plan: "india", reference: "UTR123456" }, r.cookie);
  assert.equal(pay.status, 201);
  assert.equal(pay.json.payment.amount_label, "INR 500");
  const upd = await call("POST", "/api/profile",
    { phone: "+918888888888", email: "t1new@example.com" }, r.cookie);
  assert.equal(upd.status, 200);
  assert.equal(upd.json.user.email, "t1new@example.com");
  const badPhoto = await call("POST", "/api/profile",
    { photo_data: "data:text/html;base64,AAAA" }, r.cookie);
  assert.equal(badPhoto.status, 400);
  const noAdmin = await call("GET", "/api/admin/users", null, r.cookie);
  assert.equal(noAdmin.status, 403);
  await call("POST", "/api/logout", {}, r.cookie);
  const afterOut = await call("GET", "/api/me", null, r.cookie);
  assert.equal(afterOut.status, 401);
  const wrong = await call("POST", "/api/login",
    { username: "testuser1", password: "wrongpassword" });
  assert.equal(wrong.status, 401);
  assert.match(wrong.json.error, /Invalid username\/email or password/);
  const ghost = await call("POST", "/api/login",
    { username: "nosuchuser", password: "wrongpassword" });
  assert.equal(ghost.json.error, wrong.json.error);
  const byEmail = await call("POST", "/api/login",
    { identifier: "  T1NEW@EXAMPLE.COM ", password: "password123" });
  assert.equal(byEmail.status, 200);
  await call("POST", "/api/logout", {}, byEmail.cookie);
  const login = await call("POST", "/api/login",
    { username: "testuser1", password: "password123" });
  assert.equal(login.status, 200);
  assert.equal(login.json.user.phone, "+918888888888");
  const mine = await call("GET", "/api/my/applications", null, login.cookie);
  assert.equal(mine.json.applications.length, 1);
  const del = await call("POST", "/api/delete-account",
    { password: "password123" }, login.cookie);
  assert.equal(del.status, 200);
  const gone = await call("POST", "/api/login",
    { username: "testuser1", password: "password123" });
  assert.equal(gone.status, 401);
});

test("admin via GLOBAL_JOB_ADMIN_USERNAME can list and update statuses", async () => {
  const a = await call("POST", "/api/register", reg("testadmin", "a@example.com"));
  assert.equal(a.json.user.is_admin, true);
  const u = await call("POST", "/api/register", reg("testuser2", "t2@example.com"));
  const app = await call("POST", "/api/applications",
    { category: "Content Writing" }, u.cookie);
  const users = await call("GET", "/api/admin/users", null, a.cookie);
  assert.ok(users.json.users.length >= 2);
  const upd = await call("PATCH",
    `/api/admin/applications/${app.json.application.id}/status`,
    { status: "Under Review" }, a.cookie);
  assert.equal(upd.status, 200);
  const mine = await call("GET", "/api/my/applications", null, u.cookie);
  assert.equal(mine.json.applications[0].status, "Under Review");
});

test("contact message stored and visible to admin only", async () => {
  const c = await call("POST", "/api/contact", {
    name: "Visitor", email: "v@example.com",
    subject: "Registration question", message: "How do I register?",
  });
  assert.equal(c.status, 201);
  const bad = await call("POST", "/api/contact", {
    name: "Visitor", email: "not-an-email", subject: "x", message: "hello there",
  });
  assert.equal(bad.status, 400);
  const a = await call("POST", "/api/login",
    { username: "testadmin", password: "password123" });
  const list = await call("GET", "/api/admin/contacts", null, a.cookie);
  assert.equal(list.status, 200);
  assert.ok(list.json.contacts.some((x) => x.subject === "Registration question"));
  const u = await call("POST", "/api/login",
    { username: "testuser2", password: "password123" });
  const denied = await call("GET", "/api/admin/contacts", null, u.cookie);
  assert.equal(denied.status, 403);
});

test("forgot password OTP flow with mocked Resend", async () => {
  const noMail = await call("POST", "/api/forgot-password",
    { email: "t2@example.com" });
  assert.equal(noMail.status, 503);
  let sentBody = null;
  const realFetch = globalThis.fetch;
  process.env.RESEND_API_KEY = "test-key";
  process.env.GLOBAL_JOB_MAIL_FROM = "GLOBAL JOB <noreply@example.com>";
  globalThis.fetch = async (url, opts) => {
    sentBody = JSON.parse(opts.body);
    return { ok: true };
  };
  try {
    const req = await call("POST", "/api/forgot-password",
      { email: "T2@example.com" });
    assert.equal(req.status, 200);
    assert.deepEqual(sentBody.to, ["t2@example.com"]);
    const otp = sentBody.text.match(/\b(\d{6})\b/)[1];
    const bad = await call("POST", "/api/reset-password", {
      email: "t2@example.com", otp: "000000",
      new_password: "newpassword123", confirm_password: "newpassword123" });
    assert.equal(bad.status, otp === "000000" ? 200 : 401);
    if (bad.status !== 200) {
      const ok = await call("POST", "/api/reset-password", {
        email: "t2@example.com", otp,
        new_password: "newpassword123",
        confirm_password: "newpassword123" });
      assert.equal(ok.status, 200);
    }
    const login = await call("POST", "/api/login",
      { identifier: "testuser2", password: "newpassword123" });
    assert.equal(login.status, 200);
    const reuse = await call("POST", "/api/reset-password", {
      email: "t2@example.com", otp,
      new_password: "anotherpass123", confirm_password: "anotherpass123" });
    assert.equal(reuse.status, 401);
  } finally {
    globalThis.fetch = realFetch;
    delete process.env.RESEND_API_KEY;
    delete process.env.GLOBAL_JOB_MAIL_FROM;
  }
});
