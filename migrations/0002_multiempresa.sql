-- CheckPin multi-empresa: cada empresa tiene su código de acceso, estado y usuarios.
ALTER TABLE companies ADD COLUMN code TEXT;
ALTER TABLE companies ADD COLUMN status TEXT NOT NULL DEFAULT 'active'; -- active | suspended
ALTER TABLE companies ADD COLUMN contact_name TEXT;
ALTER TABLE companies ADD COLUMN contact_email TEXT;
ALTER TABLE companies ADD COLUMN notes TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_company_code ON companies(code);

-- Usuarios de cada empresa (por ahora el administrador; luego supervisores).
CREATE TABLE IF NOT EXISTS company_users (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  email TEXT NOT NULL,
  name TEXT,
  role TEXT NOT NULL DEFAULT 'admin',      -- admin
  password_hash TEXT NOT NULL,             -- pbkdf2$iter$salt$hash
  status TEXT NOT NULL DEFAULT 'active',
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cu_company_email ON company_users(company_id, email);

-- Datos de la app de cada empresa (empleados, marcas, aprobaciones, planilla).
-- Primera versión: un documento JSON por empresa con control de versión.
CREATE TABLE IF NOT EXISTS company_state (
  company_id TEXT PRIMARY KEY REFERENCES companies(id),
  data TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Bitácora del panel del dueño.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  company_id TEXT,
  detail TEXT,
  at TEXT NOT NULL DEFAULT (datetime('now'))
);
