-- Formulario que el empleado llena desde un enlace (datos personales, contactos, trabajos y documentos).
CREATE TABLE IF NOT EXISTS employee_forms (
  token TEXT PRIMARY KEY,
  company_id TEXT NOT NULL REFERENCES companies(id),
  emp_id TEXT NOT NULL,
  data TEXT,                 -- JSON con los campos del formulario
  docs TEXT,                 -- JSON { clave: { name, type, data(dataURL) } }
  status TEXT NOT NULL DEFAULT 'pending', -- pending | submitted
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  submitted_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_forms_emp ON employee_forms(company_id, emp_id);
