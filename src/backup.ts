// Respaldo y restauración de datos.
// Un respaldo es un archivo JSON que se descarga. No depende de R2.
//  - Empresa: sus datos (empleados, expedientes, marcas, aprobaciones, planilla, configuración)
//    y los formularios que llenaron sus empleados (con documentos).
//  - Dueño: lo anterior más la cuenta de la empresa y sus usuarios; o todas las empresas juntas.

export const BACKUP_APP = "CheckPin";
export const BACKUP_FORMAT = 1;

type Row = Record<string, unknown>;

export type FormRow = {
  token: string; emp_id: string; data: string | null; docs: string | null;
  status: string; created_at: string; submitted_at: string | null;
};

export type CompanyBackup = {
  app: string; format: number; kind: "company"; created_at: string; scope: "company" | "owner";
  company: { id: string; name: string; code: string; country: string };
  state: { data: Row | null; version: number; updated_at: string | null };
  forms: FormRow[];
  /** Solo en respaldos hechos por el dueño. */
  account?: Row;
  users?: Row[];
};

export type AppBackup = { app: string; format: number; kind: "app"; created_at: string; companies: CompanyBackup[] };

const nowIso = () => new Date().toISOString();

export async function exportCompany(db: D1Database, companyId: string, owner: boolean): Promise<CompanyBackup | null> {
  const c = await db.prepare("SELECT * FROM companies WHERE id = ?").bind(companyId).first<Row>();
  if (!c) return null;
  const s = await db.prepare("SELECT data, version, updated_at FROM company_state WHERE company_id = ?")
    .bind(companyId).first<{ data: string; version: number; updated_at: string }>();
  const { results: forms } = await db.prepare(
    "SELECT token, emp_id, data, docs, status, created_at, submitted_at FROM employee_forms WHERE company_id = ? ORDER BY created_at"
  ).bind(companyId).all<FormRow>();
  const b: CompanyBackup = {
    app: BACKUP_APP, format: BACKUP_FORMAT, kind: "company", created_at: nowIso(), scope: owner ? "owner" : "company",
    company: { id: String(c.id), name: String(c.name), code: String(c.code || ""), country: String(c.country || "SV") },
    state: { data: s ? JSON.parse(s.data) : null, version: s?.version || 0, updated_at: s?.updated_at || null },
    forms: forms || [],
  };
  if (owner) {
    b.account = c;
    const { results: users } = await db.prepare("SELECT * FROM company_users WHERE company_id = ? ORDER BY created_at").bind(companyId).all<Row>();
    b.users = users || [];
  }
  return b;
}

export async function exportApp(db: D1Database): Promise<AppBackup> {
  const { results } = await db.prepare("SELECT id FROM companies ORDER BY created_at").all<{ id: string }>();
  const companies: CompanyBackup[] = [];
  for (const r of results || []) {
    const b = await exportCompany(db, r.id, true);
    if (b) companies.push(b);
  }
  return { app: BACKUP_APP, format: BACKUP_FORMAT, kind: "app", created_at: nowIso(), companies };
}

/** Resumen que la app muestra antes de confirmar la restauración. */
export function summarize(b: CompanyBackup) {
  const d = (b.state.data || {}) as { emps?: unknown[]; marks?: unknown[]; ot?: unknown[] };
  return {
    id: b.company.id, name: b.company.name, code: b.company.code, created_at: b.created_at,
    employees: Array.isArray(d.emps) ? d.emps.length : 0,
    marks: Array.isArray(d.marks) ? d.marks.length : 0,
    overtime: Array.isArray(d.ot) ? d.ot.length : 0,
    forms: b.forms.length, users: b.users?.length || 0,
  };
}

const isObj = (v: unknown): v is Row => !!v && typeof v === "object" && !Array.isArray(v);

/** Revisa que el archivo sea un respaldo válido de CheckPin. Devuelve un mensaje de error o null. */
export function checkCompanyBackup(b: unknown): string | null {
  if (!isObj(b) || b.app !== BACKUP_APP || b.kind !== "company") return "El archivo no es un respaldo de empresa de CheckPin.";
  if (Number(b.format) > BACKUP_FORMAT) return "El respaldo es de una versión más nueva de CheckPin.";
  const c = b.company as Row;
  if (!isObj(c) || typeof c.id !== "string" || !/^[\w-]{1,40}$/.test(c.id)) return "El respaldo no indica la empresa.";
  const s = b.state as Row;
  if (!isObj(s)) return "El respaldo no tiene datos.";
  if (s.data !== null && (!isObj(s.data) || !Array.isArray((s.data as Row).emps))) return "Los datos del respaldo están dañados.";
  if (!Array.isArray(b.forms)) return "Los datos del respaldo están dañados.";
  for (const f of b.forms as Row[]) if (!isObj(f) || typeof f.token !== "string" || typeof f.emp_id !== "string") return "Los formularios del respaldo están dañados.";
  if (b.users !== undefined && !Array.isArray(b.users)) return "Los usuarios del respaldo están dañados.";
  return null;
}

export function checkAppBackup(b: unknown): string | null {
  if (!isObj(b) || b.app !== BACKUP_APP || b.kind !== "app" || !Array.isArray(b.companies)) return "El archivo no es un respaldo completo de CheckPin.";
  if (Number(b.format) > BACKUP_FORMAT) return "El respaldo es de una versión más nueva de CheckPin.";
  for (const c of b.companies) { const e = checkCompanyBackup(c); if (e) return e; }
  return null;
}

const s = (v: unknown) => (v === null || v === undefined ? null : String(v));

/**
 * Reemplaza los datos de una empresa con los del respaldo, en una sola transacción.
 * withAccount (solo dueño): también la cuenta de la empresa y sus usuarios; si la empresa no existe, la crea.
 */
export async function restoreCompany(db: D1Database, b: CompanyBackup, withAccount: boolean) {
  const id = b.company.id;
  const stmts: D1PreparedStatement[] = [];
  const exists = await db.prepare("SELECT 1 FROM companies WHERE id = ?").bind(id).first();

  if (withAccount && b.account) {
    const a = b.account;
    const code = s(a.code);
    if (code) {
      const clash = await db.prepare("SELECT name FROM companies WHERE code = ? AND id <> ?").bind(code, id).first<{ name: string }>();
      if (clash) throw new Error(`El código «${code}» ya lo usa otra empresa (${clash.name}).`);
    }
    const kiosk = s(a.kiosk_token);
    if (kiosk && await db.prepare("SELECT 1 FROM companies WHERE kiosk_token = ? AND id <> ?").bind(kiosk, id).first())
      throw new Error("El enlace de empleados del respaldo ya lo usa otra empresa.");
    stmts.push(db.prepare(
      `INSERT INTO companies (id, name, country, code, status, contact_name, contact_email, notes, kiosk_token, contact_phone, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, datetime('now')))
       ON CONFLICT(id) DO UPDATE SET name = excluded.name, country = excluded.country, code = excluded.code, status = excluded.status,
         contact_name = excluded.contact_name, contact_email = excluded.contact_email, notes = excluded.notes,
         kiosk_token = excluded.kiosk_token, contact_phone = excluded.contact_phone`
    ).bind(id, s(a.name) || b.company.name, s(a.country) || "SV", code, s(a.status) === "suspended" ? "suspended" : "active",
      s(a.contact_name), s(a.contact_email), s(a.notes), kiosk, s(a.contact_phone), s(a.created_at)));
    if (Array.isArray(b.users) && b.users.length) {
      stmts.push(db.prepare("DELETE FROM company_users WHERE company_id = ?").bind(id));
      for (const u of b.users) {
        if (!s(u.id) || !s(u.email) || !s(u.password_hash)) continue;
        stmts.push(db.prepare(
          `INSERT INTO company_users (id, company_id, email, name, role, password_hash, status, last_login_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, datetime('now')))`
        ).bind(s(u.id), id, s(u.email)!.toLowerCase(), s(u.name), s(u.role) || "admin", s(u.password_hash),
          s(u.status) === "suspended" ? "suspended" : "active", s(u.last_login_at), s(u.created_at)));
      }
    }
  } else if (!exists) {
    throw new Error("La empresa del respaldo no existe en la app.");
  }

  // Datos de la app: la versión sube para que los dispositivos abiertos recarguen.
  if (b.state.data) {
    stmts.push(db.prepare(
      `INSERT INTO company_state (company_id, data, version, updated_at) VALUES (?, ?, 1, datetime('now'))
       ON CONFLICT(company_id) DO UPDATE SET data = excluded.data, version = company_state.version + 1, updated_at = datetime('now')`
    ).bind(id, JSON.stringify(b.state.data)));
  } else {
    stmts.push(db.prepare("DELETE FROM company_state WHERE company_id = ?").bind(id));
  }

  // Formularios de empleados (con sus documentos).
  stmts.push(db.prepare("DELETE FROM employee_forms WHERE company_id = ?").bind(id));
  for (const f of b.forms) {
    stmts.push(db.prepare(
      `INSERT INTO employee_forms (token, company_id, emp_id, data, docs, status, created_at, submitted_at)
       VALUES (?, ?, ?, ?, ?, ?, COALESCE(?, datetime('now')), ?)
       ON CONFLICT(token) DO NOTHING`
    ).bind(f.token, id, f.emp_id, s(f.data), s(f.docs), f.status === "submitted" ? "submitted" : "pending", s(f.created_at), s(f.submitted_at)));
  }
  stmts.push(db.prepare("DELETE FROM pin_attempts WHERE company_id = ?").bind(id));
  await db.batch(stmts);
}

export function backupFileName(prefix: string) {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${prefix}-${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}.json`;
}
