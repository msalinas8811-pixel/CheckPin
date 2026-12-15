-- Intentos fallidos de PIN en el enlace de empleados (bloqueo temporal)
CREATE TABLE IF NOT EXISTS pin_attempts (
  company_id TEXT NOT NULL,
  emp_id TEXT NOT NULL,
  fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (company_id, emp_id)
);
