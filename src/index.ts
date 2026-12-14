import { cookie, getCookie, hashPassword, randomId, safeEqual, Session, sign, unsign, verifyPassword } from "./auth";

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  // DOCS: R2Bucket;
  /** Correos de Gmail con acceso al panel del dueño, separados por coma (variable en Cloudflare). */
  OWNER_EMAILS?: string;
  /** Secretos en Cloudflare: credenciales OAuth de Google y clave para firmar sesiones. */
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  SESSION_SECRET?: string;
}

const OWNER_COOKIE = "cp_owner";
const CO_COOKIE = "cp_co";
const STATE_COOKIE = "cp_oauth";
const OWNER_TTL = 12 * 3600; // 12 h
const CO_TTL = 60 * 24 * 3600; // 60 días: el dispositivo de marcaje queda vinculado
const MAX_STATE_BYTES = 1_800_000; // D1 admite filas de hasta ~2 MB

const json = (data: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
const err = (status: number, error: string, extra: object = {}) => json({ error, ...extra }, status);
const redirect = (to: string, cookies: string[] = []) => {
  const h = new Headers({ location: to });
  cookies.forEach((c) => h.append("set-cookie", c));
  return new Response(null, { status: 302, headers: h });
};

const ownerEmails = (env: Env) =>
  (env.OWNER_EMAILS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const oauthReady = (env: Env) =>
  !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.SESSION_SECRET && ownerEmails(env).length);

const COUNTRIES = ["SV", "GT", "HN", "CR", "PA", "MX", "CO"];

function slug(s: string) {
  return s
    .normalize("NFD").replace(/[̀-ͯ]/g, "")
    .toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "")
    // quita la razón social: "importoys-s-a-de-c-v" -> "importoys"
    .replace(/-(s-?a|s-?de-?r-?l|s-?a-?s|ltda|inc|llc)(-de-c-?v)?$/, "").slice(0, 24).replace(/-+$/, "") || "empresa";
}

/** Contraseña temporal legible (sin 0/O/1/l). */
function tempPassword() {
  const abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const r = crypto.getRandomValues(new Uint8Array(12));
  return Array.from(r, (b) => abc[b % abc.length]).join("").replace(/(.{4})(?!$)/g, "$1-");
}

async function body<T = Record<string, unknown>>(req: Request): Promise<T> {
  try {
    return (await req.json()) as T;
  } catch {
    return {} as T;
  }
}

const str = (v: unknown, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");

async function audit(env: Env, actor: string, action: string, companyId: string | null, detail?: unknown) {
  await env.DB.prepare("INSERT INTO audit_log (actor, action, company_id, detail) VALUES (?, ?, ?, ?)")
    .bind(actor, action, companyId, detail ? JSON.stringify(detail) : null).run();
}

// ---------- sesiones ----------

async function ownerSession(req: Request, env: Env) {
  if (!env.SESSION_SECRET) return null;
  const s = await unsign<Session>(getCookie(req, OWNER_COOKIE), env.SESSION_SECRET);
  if (!s || s.r !== "owner" || !ownerEmails(env).includes(s.email)) return null;
  return s;
}

type CompanyCtx = { company: { id: string; name: string; code: string; country: string }; user: { id: string; email: string; name: string | null } };

async function companySession(req: Request, env: Env): Promise<CompanyCtx | null> {
  if (!env.SESSION_SECRET) return null;
  const s = await unsign<Session>(getCookie(req, CO_COOKIE), env.SESSION_SECRET);
  if (!s || s.r !== "co") return null;
  const row = await env.DB.prepare(
    `SELECT c.id, c.name, c.code, c.country, u.id AS uid, u.email, u.name AS uname
       FROM companies c JOIN company_users u ON u.company_id = c.id
      WHERE c.id = ? AND u.id = ? AND c.status = 'active' AND u.status = 'active'`
  ).bind(s.c, s.u).first<Record<string, string>>();
  if (!row) return null;
  return {
    company: { id: row.id, name: row.name, code: row.code, country: row.country },
    user: { id: row.uid, email: row.email, name: row.uname },
  };
}

// ---------- Google (panel del dueño) ----------

async function googleStart(req: Request, env: Env) {
  if (!oauthReady(env)) return redirect("/owner?error=config");
  const url = new URL(req.url);
  const state = randomId(16);
  const q = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID!,
    redirect_uri: `${url.origin}/auth/google/callback`,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  });
  return redirect(`https://accounts.google.com/o/oauth2/v2/auth?${q}`, [cookie(STATE_COOKIE, state, 600, "/auth")]);
}

async function googleCallback(req: Request, env: Env) {
  if (!oauthReady(env)) return redirect("/owner?error=config");
  const url = new URL(req.url);
  const clear = cookie(STATE_COOKIE, "", 0, "/auth");
  const state = url.searchParams.get("state") || "";
  const code = url.searchParams.get("code");
  const saved = getCookie(req, STATE_COOKIE) || "";
  if (!code || !saved || !safeEqual(state, saved)) return redirect("/owner?error=state", [clear]);

  const tok = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID!,
      client_secret: env.GOOGLE_CLIENT_SECRET!,
      redirect_uri: `${url.origin}/auth/google/callback`,
      grant_type: "authorization_code",
    }),
  });
  if (!tok.ok) return redirect("/owner?error=google", [clear]);
  const { id_token } = (await tok.json()) as { id_token?: string };
  // El id_token llega directo de Google por TLS (intercambio servidor a servidor),
  // así que basta validar sus campos (OpenID Connect Core 3.1.3.7).
  let claims: Record<string, unknown> = {};
  try {
    const part = (id_token || "").split(".")[1];
    claims = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((part.length + 3) % 4)));
  } catch {
    return redirect("/owner?error=google", [clear]);
  }
  const email = String(claims.email || "").toLowerCase();
  const issOk = claims.iss === "https://accounts.google.com" || claims.iss === "accounts.google.com";
  if (!issOk || claims.aud !== env.GOOGLE_CLIENT_ID || claims.email_verified !== true || Number(claims.exp) * 1000 < Date.now())
    return redirect("/owner?error=google", [clear]);
  if (!ownerEmails(env).includes(email)) return redirect("/owner?error=denied", [clear]);

  const exp = Math.floor(Date.now() / 1000) + OWNER_TTL;
  const token = await sign({ r: "owner", email, name: String(claims.name || ""), exp }, env.SESSION_SECRET!);
  await audit(env, email, "owner.login", null);
  return redirect("/owner", [clear, cookie(OWNER_COOKIE, token, OWNER_TTL)]);
}

// ---------- API del dueño ----------

async function ownerApi(req: Request, env: Env, path: string, owner: { email: string; name?: string }) {
  if (path === "/api/owner/me") return json({ email: owner.email, name: owner.name || "" });

  if (path === "/api/owner/companies" && req.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT c.id, c.name, c.code, c.country, c.status, c.contact_name, c.contact_email, c.notes, c.created_at,
              (SELECT email FROM company_users u WHERE u.company_id = c.id AND u.role = 'admin' ORDER BY u.created_at LIMIT 1) AS admin_email,
              (SELECT max(last_login_at) FROM company_users u WHERE u.company_id = c.id) AS last_login_at,
              s.updated_at AS data_updated_at,
              COALESCE(json_array_length(s.data, '$.emps'), 0) AS employees
         FROM companies c LEFT JOIN company_state s ON s.company_id = c.id
        ORDER BY c.created_at DESC`
    ).all();
    return json(results);
  }

  if (path === "/api/owner/companies" && req.method === "POST") {
    const b = await body(req);
    const name = str(b.name, 120);
    const country = COUNTRIES.includes(str(b.country)) ? str(b.country) : "SV";
    const adminEmail = str(b.admin_email, 160).toLowerCase();
    const adminName = str(b.admin_name, 120);
    let password = str(b.admin_password, 100);
    if (!name) return err(400, "Falta el nombre de la empresa.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) return err(400, "El correo del administrador no es válido.");
    if (password && password.length < 8) return err(400, "La contraseña debe tener al menos 8 caracteres.");
    const generated = !password;
    if (generated) password = tempPassword();

    let code = slug(str(b.code, 24) || name);
    for (let i = 2; await env.DB.prepare("SELECT 1 FROM companies WHERE code = ?").bind(code).first(); i++)
      code = `${slug(str(b.code, 24) || name).slice(0, 21)}-${i}`;

    const id = "co_" + randomId(9);
    const uid = "u_" + randomId(9);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO companies (id, name, country, code, status, contact_name, contact_email, notes) VALUES (?, ?, ?, ?, 'active', ?, ?, ?)"
      ).bind(id, name, country, code, str(b.contact_name, 120) || adminName, str(b.contact_email, 160) || adminEmail, str(b.notes, 500) || null),
      env.DB.prepare("INSERT INTO company_users (id, company_id, email, name, role, password_hash) VALUES (?, ?, ?, ?, 'admin', ?)")
        .bind(uid, id, adminEmail, adminName || null, await hashPassword(password)),
    ]);
    await audit(env, owner.email, "company.create", id, { name, code, adminEmail });
    return json({ id, name, code, country, admin_email: adminEmail, password: generated ? password : null }, 201);
  }

  const m = path.match(/^\/api\/owner\/companies\/([\w-]+)(\/reset-password)?$/);
  if (m) {
    const id = m[1];
    const company = await env.DB.prepare("SELECT id FROM companies WHERE id = ?").bind(id).first();
    if (!company) return err(404, "Empresa no encontrada.");

    if (m[2] && req.method === "POST") {
      const b = await body(req);
      let password = str(b.password, 100);
      if (password && password.length < 8) return err(400, "La contraseña debe tener al menos 8 caracteres.");
      const generated = !password;
      if (generated) password = tempPassword();
      const r = await env.DB.prepare(
        "UPDATE company_users SET password_hash = ? WHERE id = (SELECT id FROM company_users WHERE company_id = ? AND role = 'admin' ORDER BY created_at LIMIT 1)"
      ).bind(await hashPassword(password), id).run();
      if (!r.meta.changes) return err(404, "La empresa no tiene administrador.");
      await audit(env, owner.email, "company.reset_password", id);
      return json({ ok: true, password: generated ? password : null });
    }

    if (!m[2] && req.method === "PATCH") {
      const b = await body(req);
      const sets: string[] = [];
      const vals: unknown[] = [];
      const put = (col: string, v: unknown) => { sets.push(`${col} = ?`); vals.push(v); };
      if (str(b.name, 120)) put("name", str(b.name, 120));
      if (COUNTRIES.includes(str(b.country))) put("country", str(b.country));
      if (b.status === "active" || b.status === "suspended") put("status", b.status);
      if ("contact_name" in b) put("contact_name", str(b.contact_name, 120) || null);
      if ("contact_email" in b) put("contact_email", str(b.contact_email, 160) || null);
      if ("notes" in b) put("notes", str(b.notes, 500) || null);
      if (sets.length) await env.DB.prepare(`UPDATE companies SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, id).run();
      const adminEmail = str(b.admin_email, 160).toLowerCase();
      if (adminEmail) {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) return err(400, "El correo del administrador no es válido.");
        await env.DB.prepare(
          "UPDATE company_users SET email = ? WHERE id = (SELECT id FROM company_users WHERE company_id = ? AND role = 'admin' ORDER BY created_at LIMIT 1)"
        ).bind(adminEmail, id).run();
      }
      await audit(env, owner.email, "company.update", id, b.status ? { status: b.status } : undefined);
      return json({ ok: true });
    }
  }
  return err(404, "not found");
}

// ---------- API de la empresa ----------

async function companyLogin(req: Request, env: Env) {
  if (!env.SESSION_SECRET) return err(503, "La app aún no está configurada (falta SESSION_SECRET).");
  const b = await body(req);
  const code = slug(str(b.code, 40));
  const email = str(b.email, 160).toLowerCase();
  const password = str(b.password, 100);
  const row = await env.DB.prepare(
    `SELECT c.id AS cid, c.status AS cstatus, u.id AS uid, u.password_hash, u.status AS ustatus
       FROM companies c JOIN company_users u ON u.company_id = c.id
      WHERE c.code = ? AND u.email = ?`
  ).bind(code, email).first<Record<string, string>>();
  const ok = row ? await verifyPassword(password, row.password_hash) : await verifyPassword(password, "pbkdf2$100000$AAAA$AAAA");
  if (!row || !ok) return err(401, "Código de empresa, correo o contraseña incorrectos.");
  if (row.cstatus !== "active" || row.ustatus !== "active") return err(403, "Esta empresa está suspendida. Contacta a CheckPin.");
  await env.DB.prepare("UPDATE company_users SET last_login_at = datetime('now') WHERE id = ?").bind(row.uid).run();
  const token = await sign({ r: "co", c: row.cid, u: row.uid, exp: Math.floor(Date.now() / 1000) + CO_TTL }, env.SESSION_SECRET);
  return json({ ok: true }, 200, { "set-cookie": cookie(CO_COOKIE, token, CO_TTL) });
}

async function companyApi(req: Request, env: Env, path: string, ctx: CompanyCtx) {
  if (path === "/api/session") return json(ctx);

  if (path === "/api/unlock" && req.method === "POST") {
    const { password } = await body<{ password?: string }>(req);
    const row = await env.DB.prepare("SELECT password_hash FROM company_users WHERE id = ?").bind(ctx.user.id).first<{ password_hash: string }>();
    const ok = !!row && (await verifyPassword(String(password || ""), row.password_hash));
    return ok ? json({ ok: true }) : err(401, "Contraseña incorrecta.");
  }

  if (path === "/api/state" && req.method === "GET") {
    const row = await env.DB.prepare("SELECT data, version, updated_at FROM company_state WHERE company_id = ?")
      .bind(ctx.company.id).first<{ data: string; version: number; updated_at: string }>();
    return json({ data: row ? JSON.parse(row.data) : null, version: row ? row.version : 0, updated_at: row?.updated_at || null });
  }

  if (path === "/api/state" && req.method === "PUT") {
    const text = await req.text();
    if (text.length > MAX_STATE_BYTES) return err(413, "Los datos de la empresa superan el límite de esta versión.");
    let b: { data?: unknown; version?: number };
    try { b = JSON.parse(text); } catch { return err(400, "JSON inválido."); }
    if (!b.data || typeof b.data !== "object") return err(400, "Faltan datos.");
    const base = Number(b.version) || 0;
    const data = JSON.stringify(b.data);
    const r = base === 0
      ? await env.DB.prepare("INSERT OR IGNORE INTO company_state (company_id, data, version) VALUES (?, ?, 1)").bind(ctx.company.id, data).run()
      : await env.DB.prepare(
          "UPDATE company_state SET data = ?, version = version + 1, updated_at = datetime('now') WHERE company_id = ? AND version = ?"
        ).bind(data, ctx.company.id, base).run();
    if (!r.meta.changes) {
      // Otro dispositivo guardó antes: se devuelve la versión actual para combinar.
      const cur = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?")
        .bind(ctx.company.id).first<{ data: string; version: number }>();
      return err(409, "conflict", { data: cur ? JSON.parse(cur.data) : null, version: cur?.version || 0 });
    }
    return json({ ok: true, version: base + 1 });
  }
  return err(404, "not found");
}

// ---------- router ----------

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/auth/google/start") return googleStart(req, env);
    if (path === "/auth/google/callback") return googleCallback(req, env);
    if (path === "/auth/logout") return redirect("/owner", [cookie(OWNER_COOKIE, "", 0)]);

    if (path.startsWith("/api/")) {
      // Protección CSRF: toda escritura debe traer esta cabecera (un formulario de otro sitio no puede ponerla).
      if (req.method !== "GET" && req.headers.get("x-checkpin") !== "1") return err(403, "forbidden");

      if (path === "/api/health") {
        const r = await env.DB.prepare("SELECT count(*) AS tables FROM sqlite_master WHERE type='table'").first();
        return json({ ok: true, app: "CheckPin", db: r, owner_login: oauthReady(env) });
      }

      if (path.startsWith("/api/owner/")) {
        const owner = await ownerSession(req, env);
        if (!owner) return err(401, "Inicia sesión con Google.", { configured: oauthReady(env) });
        return ownerApi(req, env, path, owner);
      }

      if (path === "/api/login" && req.method === "POST") return companyLogin(req, env);
      if (path === "/api/logout" && req.method === "POST") return json({ ok: true }, 200, { "set-cookie": cookie(CO_COOKIE, "", 0) });

      const ctx = await companySession(req, env);
      if (!ctx) return err(401, "Inicia sesión con los datos de tu empresa.");
      return companyApi(req, env, path, ctx);
    }

    return env.ASSETS.fetch(req);
  },
} satisfies ExportedHandler<Env>;
