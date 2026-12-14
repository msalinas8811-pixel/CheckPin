-- CheckPin: esquema inicial (D1 / SQLite)
CREATE TABLE IF NOT EXISTS companies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT NOT NULL DEFAULT 'SV',
  admin_pin_hash TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  name TEXT NOT NULL,
  lat REAL NOT NULL,
  lng REAL NOT NULL,
  radius_m INTEGER NOT NULL DEFAULT 150,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS employees (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  site_id TEXT REFERENCES sites(id),
  code TEXT,
  full_name TEXT NOT NULL,
  position TEXT,
  dui TEXT,
  nit TEXT,
  isss TEXT,
  afp TEXT,
  phone TEXT,
  email TEXT,
  hire_date TEXT,
  monthly_salary REAL NOT NULL DEFAULT 0,
  daily_hours REAL NOT NULL DEFAULT 8,
  pin_hash TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_emp_company ON employees(company_id);

CREATE TABLE IF NOT EXISTS punches (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  site_id TEXT REFERENCES sites(id),
  work_date TEXT NOT NULL,
  in_at TEXT NOT NULL,
  out_at TEXT,
  in_lat REAL, in_lng REAL, in_dist_m INTEGER,
  out_lat REAL, out_lng REAL, out_dist_m INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_punch_emp_date ON punches(employee_id, work_date);

CREATE TABLE IF NOT EXISTS overtime_requests (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  punch_id TEXT REFERENCES punches(id),
  work_date TEXT NOT NULL,
  minutes INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | approved | rejected
  decided_by TEXT,
  decided_at TEXT,
  note TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ot_status ON overtime_requests(status);

CREATE TABLE IF NOT EXISTS adjustments (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  period TEXT NOT NULL,          -- ej. 2026-12
  kind TEXT NOT NULL,            -- bono, descuento, anticipo...
  amount REAL NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS employee_documents (
  id TEXT PRIMARY KEY,
  employee_id TEXT NOT NULL REFERENCES employees(id),
  title TEXT NOT NULL,
  r2_key TEXT NOT NULL,          -- ruta del archivo en R2
  mime TEXT,
  size_bytes INTEGER,
  uploaded_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS payroll_runs (
  id TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  period_start TEXT NOT NULL,
  period_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft', -- draft | closed
  totals_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
