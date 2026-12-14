-- Enlace propio para que los empleados marquen (sin contraseña) y teléfono de WhatsApp del cliente.
ALTER TABLE companies ADD COLUMN kiosk_token TEXT;
ALTER TABLE companies ADD COLUMN contact_phone TEXT;
UPDATE companies SET kiosk_token = lower(hex(randomblob(16))) WHERE kiosk_token IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_company_kiosk ON companies(kiosk_token);
