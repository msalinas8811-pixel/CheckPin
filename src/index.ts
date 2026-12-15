import { cookie, getCookie, hashPassword, randomId, safeEqual, Session, sign, unsign, verifyPassword } from "./auth";
import { AppBackup, backupFileName, checkAppBackup, checkCompanyBackup, CompanyBackup, exportApp, exportCompany, restoreCompany, summarize } from "./backup";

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
const CO_TTL = 7 * 24 * 3600; // 7 días en el panel del administrador de la empresa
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

const MAX_BACKUP_BYTES = 90_000_000; // límite de cuerpo de una petición a Workers: 100 MB

/** Entrega un respaldo como archivo .json para descargar. */
const download = (data: unknown, name: string) =>
  new Response(JSON.stringify(data), {
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "content-disposition": `attachment; filename="${name}"` },
  });

async function readBackup(req: Request): Promise<Record<string, unknown> | Response> {
  const text = await req.text();
  if (text.length > MAX_BACKUP_BYTES) return err(413, "El archivo es demasiado grande.");
  try { const b = JSON.parse(text); return b && typeof b === "object" ? b : err(400, "Archivo inválido."); } catch { return err(400, "El archivo no es un respaldo válido (JSON dañado)."); }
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

type CompanyCtx = { company: { id: string; name: string; code: string; country: string; kiosk_token: string }; user: { id: string; email: string; name: string | null } };

async function companySession(req: Request, env: Env): Promise<CompanyCtx | null> {
  if (!env.SESSION_SECRET) return null;
  const s = await unsign<Session>(getCookie(req, CO_COOKIE), env.SESSION_SECRET);
  if (!s || s.r !== "co") return null;
  const row = await env.DB.prepare(
    `SELECT c.id, c.name, c.code, c.country, c.kiosk_token, u.id AS uid, u.email, u.name AS uname
       FROM companies c JOIN company_users u ON u.company_id = c.id
      WHERE c.id = ? AND u.id = ? AND c.status = 'active' AND u.status = 'active'`
  ).bind(s.c, s.u).first<Record<string, string>>();
  if (!row) return null;
  return {
    company: { id: row.id, name: row.name, code: row.code, country: row.country, kiosk_token: row.kiosk_token },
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
              c.kiosk_token, c.contact_phone, s.updated_at AS data_updated_at,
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
    const kiosk = randomId(18);
    const phone = str(b.contact_phone, 30).replace(/[^\d+]/g, "") || null;
    const uid = "u_" + randomId(9);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO companies (id, name, country, code, status, contact_name, contact_email, notes, kiosk_token, contact_phone) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)"
      ).bind(id, name, country, code, str(b.contact_name, 120) || adminName, str(b.contact_email, 160) || adminEmail, str(b.notes, 500) || null, kiosk, phone),
      env.DB.prepare("INSERT INTO company_users (id, company_id, email, name, role, password_hash) VALUES (?, ?, ?, ?, 'admin', ?)")
        .bind(uid, id, adminEmail, adminName || null, await hashPassword(password)),
    ]);
    await audit(env, owner.email, "company.create", id, { name, code, adminEmail });
    return json({ id, name, code, country, admin_email: adminEmail, kiosk_token: kiosk, contact_phone: phone, password: generated ? password : null }, 201);
  }

  if (path === "/api/owner/backup" && req.method === "GET") {
    const id = new URL(req.url).searchParams.get("company");
    if (id) {
      const b = await exportCompany(env.DB, id, true);
      if (!b) return err(404, "Empresa no encontrada.");
      await audit(env, owner.email, "backup.company", id);
      return download(b, backupFileName(`checkpin-${b.company.code || "empresa"}`));
    }
    const all = await exportApp(env.DB);
    await audit(env, owner.email, "backup.app", null, { companies: all.companies.length });
    return download(all, backupFileName("checkpin-app-completa"));
  }

  if (path === "/api/owner/restore" && req.method === "POST") {
    const b = await readBackup(req);
    if (b instanceof Response) return b;
    // { backup, only?: id de una empresa dentro de un respaldo completo }
    const backup = (b.backup ?? b) as Record<string, unknown>;
    const only = typeof b.only === "string" ? b.only : "";
    let list: CompanyBackup[];
    if (backup.kind === "app") {
      const e = checkAppBackup(backup); if (e) return err(400, e);
      list = (backup as unknown as AppBackup).companies.filter((c) => !only || c.company.id === only);
      if (!list.length) return err(404, "Esa empresa no está en el respaldo.");
    } else {
      const e = checkCompanyBackup(backup); if (e) return err(400, e);
      list = [backup as unknown as CompanyBackup];
    }
    await pinTable(env);
    const results: { id: string; name: string; ok: boolean; error?: string }[] = [];
    for (const c of list) {
      try {
        await restoreCompany(env.DB, c, true);
        results.push({ id: c.company.id, name: c.company.name, ok: true });
      } catch (x) {
        results.push({ id: c.company.id, name: c.company.name, ok: false, error: x instanceof Error ? x.message : String(x) });
      }
    }
    await audit(env, owner.email, backup.kind === "app" ? "restore.app" : "restore.company", list.length === 1 ? list[0].company.id : null,
      { from: backup.created_at, results: results.map((r) => ({ id: r.id, ok: r.ok })) });
    return json({ ok: results.every((r) => r.ok), results, summary: list.map(summarize) });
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
      if ("contact_phone" in b) put("contact_phone", str(b.contact_phone, 30).replace(/[^\d+]/g, "") || null);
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
  if (path === "/api/forms") return adminFormApi(req, env, ctx, new URL(req.url));

  if (path === "/api/unlock" && req.method === "POST") {
    const { password } = await body<{ password?: string }>(req);
    const row = await env.DB.prepare("SELECT password_hash FROM company_users WHERE id = ?").bind(ctx.user.id).first<{ password_hash: string }>();
    const ok = !!row && (await verifyPassword(String(password || ""), row.password_hash));
    return ok ? json({ ok: true }) : err(401, "Contraseña incorrecta.");
  }

  if (path === "/api/backup" && req.method === "GET") {
    const b = await exportCompany(env.DB, ctx.company.id, false);
    if (!b) return err(404, "Empresa no encontrada.");
    await audit(env, ctx.user.email, "backup.company", ctx.company.id);
    return download(b, backupFileName(`checkpin-${ctx.company.code || "empresa"}`));
  }

  if (path === "/api/restore" && req.method === "POST") {
    const b = await readBackup(req);
    if (b instanceof Response) return b;
    // Restaurar reemplaza todo: se pide otra vez la contraseña del administrador.
    const row = await env.DB.prepare("SELECT password_hash FROM company_users WHERE id = ?").bind(ctx.user.id).first<{ password_hash: string }>();
    if (!row || !(await verifyPassword(str(b.password, 100), row.password_hash))) return err(401, "Contraseña incorrecta.");
    const backup = b.backup as Record<string, unknown>;
    const e = checkCompanyBackup(backup); if (e) return err(400, e);
    const cb = backup as unknown as CompanyBackup;
    // Cada empresa solo puede restaurar sus propios respaldos (así no toca a otras).
    if (cb.company.id !== ctx.company.id) return err(403, "Este respaldo es de otra empresa.", { other: cb.company.name });
    await pinTable(env);
    await restoreCompany(env.DB, cb, false);
    await audit(env, ctx.user.email, "restore.company", ctx.company.id, { from: cb.created_at });
    const st = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?").bind(ctx.company.id).first<{ data: string; version: number }>();
    return json({ ok: true, summary: summarize(cb), data: st ? JSON.parse(st.data) : null, version: st?.version || 0 });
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


// ---------- enlace de empleados (marcaje) ----------
// Los empleados no ven salarios ni datos personales: el servidor solo entrega lo necesario
// para marcar, y valida el PIN y la ubicación al registrar la marca.

type Mark = { id: string; emp: string; date: string; in: number; out: number | null; inD?: number; outD?: number | null; worked?: number; normal?: number; extra?: number; tz?: number };
type Ot = { id: string; emp: string; mark: string; date: string; h: number; st: string; at: number };
type State = {
  country: string; demo?: string; biz: { name: string; lat: number; lng: number; rad: number };
  rules: Record<string, { daily: number; weekly: number; brk: number; [k: string]: unknown }>;
  emps: { id: string; name: string; color?: string; pin?: string; [k: string]: unknown }[];
  marks: Mark[]; ot: Ot[]; [k: string]: unknown;
};

function mondayOf(date: string) {
  const [y, m, d] = date.split("-").map(Number);
  const x = new Date(Date.UTC(y, m - 1, d));
  x.setUTCDate(x.getUTCDate() - ((x.getUTCDay() + 6) % 7));
  return x.toISOString().slice(0, 10);
}

/** Igual que closeShift() de la app: horas normales a planilla y extra a aprobación. */
type Slot = { on?: boolean; a?: string; b?: string };
const toMin = (x?: string) => { const m = /^(\d{1,2}):(\d{2})$/.exec(x || ""); return m ? +m[1] * 60 + +m[2] : null; };

/** Jornada del empleado: 'ley' (reglas del país), 'horas' (meta propia) u 'horario' (entrada y salida por día). Igual que jor() de la app. */
function jornada(e: Record<string, unknown> | undefined, r: { daily: number; weekly: number }) {
  const jt = (e?.jt as string) || "ley";
  if (jt === "horas") return { daily: +(e!.hd as number) > 0 ? +(e!.hd as number) : r.daily, weekly: +(e!.hw as number) > 0 ? +(e!.hw as number) : r.weekly, sch: null };
  if (jt === "horario" && Array.isArray(e!.sch)) return { daily: r.daily, weekly: r.weekly, sch: e!.sch as Slot[] };
  return { daily: r.daily, weekly: r.weekly, sch: null };
}

function closeShift(S: State, m: Mark): Ot | null {
  const r = S.rules[S.country];
  const J = jornada(S.emps.find((x) => x.id === m.emp), r);
  const raw = ((m.out as number) - m.in) / 36e5;
  let worked = raw;
  if (worked > 6) worked -= r.brk / 60;
  worked = Math.max(0, worked);
  let normal: number;
  if (J.sch) {
    // El horario está en hora local del negocio; m.tz es el desfase del dispositivo al marcar (minutos, como getTimezoneOffset).
    const tz = typeof m.tz === "number" ? m.tz : 360;
    const [y, mo, d] = m.date.split("-").map(Number);
    const sl = J.sch[new Date(Date.UTC(y, mo - 1, d)).getUTCDay()];
    const a = toMin(sl?.a), b = toMin(sl?.b);
    if (sl?.on && a !== null && b !== null) {
      const base = Date.UTC(y, mo - 1, d) + tz * 6e4;
      const st = base + a * 6e4;
      let en = base + b * 6e4;
      if (en <= st) en += 864e5;
      const ov = Math.max(0, Math.min(m.out as number, en) - Math.max(m.in, st)) / 36e5;
      normal = Math.min(worked, Math.max(0, ov - (raw > 6 ? r.brk / 60 : 0)));
    } else normal = 0;
  } else {
    const wk = mondayOf(m.date);
    const before = S.marks
      .filter((x) => x.emp === m.emp && x.id !== m.id && x.out && x.date < m.date && mondayOf(x.date) === wk)
      .reduce((a, x) => a + (x.normal || 0), 0);
    normal = Math.min(worked, J.daily, Math.max(0, J.weekly - before));
  }
  const extra = Math.round((worked - normal) * 100) / 100;
  m.worked = worked; m.normal = normal; m.extra = extra;
  if (extra < 0.25) return null;
  const ot: Ot = { id: randomId(6), emp: m.emp, mark: m.id, date: m.date, h: extra, st: "pend", at: Date.now() };
  S.ot.push(ot);
  return ot;
}

function distM(a: { lat: number; lng: number }, b: { lat: number; lng: number }) {
  const r = 6371000, k = Math.PI / 180, dl = (b.lat - a.lat) * k, dn = (b.lng - a.lng) * k;
  const x = Math.sin(dl / 2) ** 2 + Math.cos(a.lat * k) * Math.cos(b.lat * k) * Math.sin(dn / 2) ** 2;
  return 2 * r * Math.asin(Math.sqrt(x));
}

function kioskView(S: State) {
  const since = Date.now() - 21 * 864e5;
  const marks = S.marks.filter((m) => !m.out || m.in >= since);
  const ids = new Set(marks.map((m) => m.id));
  return {
    country: S.country, demo: S.demo, biz: S.biz,
    rules: { [S.country]: S.rules[S.country] },
    emps: S.emps.map((e) => ({ id: e.id, name: e.name, color: e.color, role: e.role })),
    marks, ot: S.ot.filter((o) => ids.has(o.mark)).map((o) => ({ id: o.id, emp: o.emp, mark: o.mark, date: o.date, h: o.h, st: o.st })),
    adj: {},
  };
}

// ---------- intentos de PIN (bloqueo tras varios fallos) ----------
const PIN_MAX_FAILS = 5, PIN_LOCK_MS = 5 * 60_000;
let pinTableReady = false;
async function pinTable(env: Env) {
  if (pinTableReady) return;
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS pin_attempts (company_id TEXT NOT NULL, emp_id TEXT NOT NULL, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (company_id, emp_id))").run();
  pinTableReady = true;
}
/** Revisa el PIN con bloqueo temporal. Devuelve null si es correcto, o la respuesta de error. */
async function checkPin(env: Env, companyId: string, e: { id: string; pin?: string } | undefined, pin: unknown): Promise<Response | null> {
  if (!e) return err(401, "PIN incorrecto.");
  await pinTable(env);
  const now = Date.now();
  const row = await env.DB.prepare("SELECT fails, locked_until FROM pin_attempts WHERE company_id = ? AND emp_id = ?")
    .bind(companyId, e.id).first<{ fails: number; locked_until: number }>();
  if (row && row.locked_until > now) {
    const min = Math.ceil((row.locked_until - now) / 60_000);
    return err(429, `Demasiados intentos. Espera ${min} min.`, { wait: min });
  }
  const ok = !!e.pin && /^\d{4}$/.test(String(pin || "")) && safeEqual(String(pin), String(e.pin));
  if (ok) {
    if (row) await env.DB.prepare("DELETE FROM pin_attempts WHERE company_id = ? AND emp_id = ?").bind(companyId, e.id).run();
    return null;
  }
  const fails = (row && row.locked_until <= now && row.locked_until ? 0 : row?.fails || 0) + 1;
  const lock = fails >= PIN_MAX_FAILS ? now + PIN_LOCK_MS : 0;
  await env.DB.prepare("INSERT INTO pin_attempts (company_id, emp_id, fails, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(company_id, emp_id) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until")
    .bind(companyId, e.id, lock ? 0 : fails, lock).run();
  if (lock) return err(429, `Demasiados intentos. Espera ${PIN_LOCK_MS / 60_000} min.`, { wait: PIN_LOCK_MS / 60_000 });
  return err(401, "PIN incorrecto.", { left: PIN_MAX_FAILS - fails });
}

async function kioskApi(req: Request, env: Env, token: string, action: string | undefined) {
  const co = await env.DB.prepare("SELECT id, name, code, country, status FROM companies WHERE kiosk_token = ?")
    .bind(token).first<{ id: string; name: string; code: string; country: string; status: string }>();
  if (!co) return err(404, "Enlace no válido.");
  if (co.status !== "active") return err(403, "Esta empresa está suspendida. Contacta a CheckPin.");

  if (!action && req.method === "GET") {
    const row = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?").bind(co.id).first<{ data: string; version: number }>();
    return json({ company: { name: co.name, country: co.country }, data: row ? kioskView(JSON.parse(row.data)) : null, version: row?.version || 0 });
  }

  if (action === "pin" && req.method === "POST") {
    const b = await body<{ emp?: string; pin?: string }>(req);
    const row = await env.DB.prepare("SELECT data FROM company_state WHERE company_id = ?").bind(co.id).first<{ data: string }>();
    const S = row ? (JSON.parse(row.data) as State) : null;
    const bad = await checkPin(env, co.id, S?.emps.find((x) => x.id === b.emp), b.pin);
    return bad || json({ ok: true });
  }

  if (action === "punch" && req.method === "POST") {
    const b = await body<{ emp?: string; pin?: string; lat?: number; lng?: number; sim?: boolean; date?: string; tzo?: number }>(req);
    for (let attempt = 0; attempt < 4; attempt++) {
      const row = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?").bind(co.id).first<{ data: string; version: number }>();
      if (!row) return err(409, "La empresa aún no tiene empleados.");
      const S = JSON.parse(row.data) as State;
      const e = S.emps.find((x) => x.id === b.emp);
      if (attempt === 0) { const bad = await checkPin(env, co.id, e, b.pin); if (bad) return bad; }
      else if (!e || !e.pin || !safeEqual(String(b.pin || ""), String(e.pin))) return err(401, "PIN incorrecto.");
      if (!e) return err(401, "PIN incorrecto.");
      if (typeof b.lat !== "number" || typeof b.lng !== "number") return err(400, "Falta la ubicación.");
      if (S.demo === "real" && b.sim) return err(403, "Se requiere el GPS real del dispositivo.");
      const d = Math.round(distM({ lat: b.lat, lng: b.lng }, S.biz));
      if (d > S.biz.rad) return err(403, "fuera", { dist: d, rad: S.biz.rad });
      const now = Date.now();
      const date = /^\d{4}-\d{2}-\d{2}$/.test(String(b.date)) ? String(b.date) : new Date(now).toISOString().slice(0, 10);
      let m = S.marks.find((x) => x.emp === e.id && !x.out);
      let ot: Ot | null = null;
      const tz = typeof b.tzo === "number" && Math.abs(b.tzo) <= 840 ? Math.round(b.tzo) : undefined;
      if (!m) { m = { id: randomId(6), emp: e.id, date, in: now, out: null, inD: d, tz }; S.marks.push(m); }
      else { m.out = now; m.outD = d; ot = closeShift(S, m); }
      const r = await env.DB.prepare("UPDATE company_state SET data = ?, version = version + 1, updated_at = datetime('now') WHERE company_id = ? AND version = ?")
        .bind(JSON.stringify(S), co.id, row.version).run();
      if (r.meta.changes) return json({ ok: true, mark: m, ot, dist: d, version: row.version + 1 });
    }
    return err(503, "Intenta de nuevo.");
  }
  return err(404, "not found");
}


// ---------- formulario del empleado ----------
const FORM_FIELDS = ["nombre", "nacimiento", "telefono", "dui", "nit", "isss", "afp", "estadoCivil", "correo", "direccion", "municipio",
  "departamento", "e1n", "e1p", "e1t", "e2n", "e2p", "e2t", "intro", "estudios"];
const DOC_KEYS = ["foto", "duiF", "duiR", "nit", "antecedentes", "solvencia"];
const MAX_FORM_BYTES = 1_900_000;

function cleanForm(raw: Record<string, unknown>) {
  const d: Record<string, unknown> = {};
  for (const k of FORM_FIELDS) d[k] = str(raw[k], k === "intro" || k === "estudios" || k === "direccion" ? 1500 : 160);
  const jobs = Array.isArray(raw.trabajos) ? raw.trabajos.slice(0, 8) : [];
  d.trabajos = jobs.map((j: Record<string, unknown>) => ({
    empresa: str(j?.empresa, 120), puesto: str(j?.puesto, 120), desde: str(j?.desde, 20), hasta: str(j?.hasta, 20),
    motivo: str(j?.motivo, 300), tel: str(j?.tel, 40),
  }));
  return d;
}

async function formByToken(env: Env, token: string) {
  return env.DB.prepare(
    `SELECT f.token, f.company_id, f.emp_id, f.data, f.docs, f.status, f.submitted_at, c.name AS cname, c.status AS cstatus
       FROM employee_forms f JOIN companies c ON c.id = f.company_id WHERE f.token = ?`
  ).bind(token).first<Record<string, string>>();
}

const docMeta = (docs: Record<string, { name: string; type: string; data?: string }>) =>
  Object.fromEntries(Object.entries(docs).map(([k, v]) => [k, { name: v.name, type: v.type }]));

async function publicFormApi(req: Request, env: Env, token: string) {
  const f = await formByToken(env, token);
  if (!f) return err(404, "Enlace no válido.");
  if (f.cstatus !== "active") return err(403, "Esta empresa está suspendida.");
  const st = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?").bind(f.company_id).first<{ data: string; version: number }>();
  const S = st ? (JSON.parse(st.data) as State) : null;
  const e = S?.emps.find((x) => x.id === f.emp_id);
  if (!e) return err(404, "Este enlace ya no está activo. Pide uno nuevo a tu empresa.");

  if (req.method === "GET") {
    const prev = f.data ? JSON.parse(f.data) : {
      nombre: e.name, dui: e.doc, nit: e.nit, isss: e.isss, afp: e.afp, telefono: e.phone, correo: e.email, trabajos: [],
    };
    return json({ company: f.cname, data: prev, docs: docMeta(f.docs ? JSON.parse(f.docs) : {}), status: f.status, submitted_at: f.submitted_at });
  }

  if (req.method === "POST") {
    const text = await req.text();
    if (text.length > MAX_FORM_BYTES + 50_000) return err(413, "Los archivos pesan demasiado. Usa fotos más livianas.");
    let b: { data?: Record<string, unknown>; docs?: Record<string, { name?: string; type?: string; data?: string } | null> };
    try { b = JSON.parse(text); } catch { return err(400, "Datos inválidos."); }
    const d = cleanForm(b.data || {});
    if (!d.nombre || !d.telefono || !d.dui) return err(400, "Completa nombre, teléfono y documento de identidad.");
    const docs: Record<string, { name: string; type: string; data: string }> = f.docs ? JSON.parse(f.docs) : {};
    for (const k of DOC_KEYS) {
      const v = b.docs?.[k];
      if (v === null) delete docs[k];
      else if (v && typeof v.data === "string" && /^data:(image\/(jpeg|png|webp)|application\/pdf);base64,/.test(v.data))
        docs[k] = { name: str(v.name, 120) || k, type: v.data.slice(5, v.data.indexOf(";")), data: v.data };
    }
    const docsJson = JSON.stringify(docs);
    if (docsJson.length + JSON.stringify(d).length > MAX_FORM_BYTES) return err(413, "Los archivos pesan demasiado. Usa fotos más livianas.");
    const at = new Date().toISOString().slice(0, 19).replace("T", " ");
    await env.DB.prepare("UPDATE employee_forms SET data = ?, docs = ?, status = 'submitted', submitted_at = ? WHERE token = ?")
      .bind(JSON.stringify(d), docsJson, at, token).run();

    // Copia los datos principales al expediente del empleado.
    const emerg = [[d.e1n, d.e1p, d.e1t], [d.e2n, d.e2p, d.e2t]]
      .filter((c) => c[0]).map((c) => `${c[0]}${c[1] ? ` (${c[1]})` : ""}${c[2] ? ` ${c[2]}` : ""}`).join(" · ");
    for (let attempt = 0; attempt < 4; attempt++) {
      const row = await env.DB.prepare("SELECT data, version FROM company_state WHERE company_id = ?").bind(f.company_id).first<{ data: string; version: number }>();
      if (!row) break;
      const S2 = JSON.parse(row.data) as State;
      const e2 = S2.emps.find((x) => x.id === f.emp_id);
      if (!e2) break;
      Object.assign(e2, {
        name: d.nombre, doc: d.dui, nit: d.nit || e2.nit, isss: d.isss || e2.isss, afp: d.afp || e2.afp,
        phone: d.telefono, email: d.correo || e2.email, emerg: emerg || e2.emerg, form: { at },
      });
      const r = await env.DB.prepare("UPDATE company_state SET data = ?, version = version + 1, updated_at = datetime('now') WHERE company_id = ? AND version = ?")
        .bind(JSON.stringify(S2), f.company_id, row.version).run();
      if (r.meta.changes) break;
    }
    return json({ ok: true });
  }
  return err(404, "not found");
}

async function adminFormApi(req: Request, env: Env, ctx: CompanyCtx, url: URL) {
  if (req.method === "POST") {
    const { emp } = await body<{ emp?: string }>(req);
    if (!emp || emp.length > 40) return err(400, "Falta el empleado.");
    let row = await env.DB.prepare("SELECT token, status, submitted_at FROM employee_forms WHERE company_id = ? AND emp_id = ?")
      .bind(ctx.company.id, emp).first<Record<string, string>>();
    if (!row) {
      const token = randomId(18);
      await env.DB.prepare("INSERT INTO employee_forms (token, company_id, emp_id) VALUES (?, ?, ?)").bind(token, ctx.company.id, emp).run();
      row = { token, status: "pending", submitted_at: "" };
    }
    return json(row);
  }
  const emp = url.searchParams.get("emp") || "";
  const row = await env.DB.prepare("SELECT token, status, submitted_at, data, docs FROM employee_forms WHERE company_id = ? AND emp_id = ?")
    .bind(ctx.company.id, emp).first<Record<string, string>>();
  if (!row) return json(null);
  return json({ token: row.token, status: row.status, submitted_at: row.submitted_at,
    data: row.data ? JSON.parse(row.data) : null, docs: url.searchParams.get("docs") ? (row.docs ? JSON.parse(row.docs) : {}) : docMeta(row.docs ? JSON.parse(row.docs) : {}) });
}

// ---------- router ----------

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/auth/google/start") return googleStart(req, env);
    if (path === "/auth/google/callback") return googleCallback(req, env);
    if (/^\/f\/[\w-]{16,64}$/.test(path)) return env.ASSETS.fetch(new Request(new URL("/form", url), req));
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

      const k = path.match(/^\/api\/kiosk\/([\w-]{16,64})(?:\/(punch|pin))?$/);
      if (k) return kioskApi(req, env, k[1], k[2]);

      const fm = path.match(/^\/api\/f\/([\w-]{16,64})$/);
      if (fm) return publicFormApi(req, env, fm[1]);

      if (path === "/api/login" && req.method === "POST") return companyLogin(req, env);
      if (path === "/api/logout" && req.method === "POST") return json({ ok: true }, 200, { "set-cookie": cookie(CO_COOKIE, "", 0) });

      const ctx = await companySession(req, env);
      if (!ctx) return err(401, "Inicia sesión con los datos de tu empresa.");
      return companyApi(req, env, path, ctx);
    }

    return env.ASSETS.fetch(req);
  },
} satisfies ExportedHandler<Env>;
