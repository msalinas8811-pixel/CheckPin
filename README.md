# CheckPin

Control de asistencia con geolocalización, horas extra con aprobación, planilla y expedientes. Bilingüe EN/ES.

## Infraestructura (Cloudflare)
- **Worker** `checkpin`: sirve la app (`public/`) y la API (`/api/*`).
- **D1** `checkpin-db` (ENAM): datos. Esquema en `migrations/`.
- **R2** `checkpin-docs`: documentos de expediente (pendiente de activar R2 en la cuenta).

## Desarrollo
```bash
npm install
npm run dev        # local
npm run deploy     # publicar
npm run db:migrate # aplicar migraciones a D1
```

## Despliegue automático
Cloudflare Workers Builds está conectado a este repositorio: cada push a `main`
compila y publica el Worker (`npx wrangler deploy`). No hace falta GitHub Actions.

## Multi-empresa (SaaS)
- **Panel del dueño** en `/owner`: el dueño entra con Google (solo los correos de `OWNER_EMAILS`),
  da de alta empresas con su administrador, las suspende o activa y genera contraseñas nuevas.
- **Panel del administrador de la empresa** en `/admin`: entra con *código de empresa + correo + contraseña*
  (sesión de 7 días, botón «Cerrar sesión»).
- **Enlace de empleados** en `/m/<token>`: solo para marcar, sin contraseña. El servidor entrega solo
  nombres y marcas (sin salarios ni PIN) y valida el PIN y la ubicación al marcar.
- Al crear una empresa, el panel del dueño arma el mensaje con los enlaces y datos de acceso y lo envía
  por WhatsApp (wa.me) o correo (mailto).
- Datos separados por empresa en D1 (`company_state`, un documento JSON por empresa con versión;
  si dos dispositivos guardan a la vez se combinan los cambios).

### Configuración en Cloudflare (Worker `checkpin` → Settings → Variables and Secrets)
| Nombre | Tipo | Valor |
|---|---|---|
| `GOOGLE_CLIENT_ID` | Secret | ID de cliente OAuth (Google Cloud) |
| `GOOGLE_CLIENT_SECRET` | Secret | Secreto de cliente OAuth |
| `SESSION_SECRET` | Secret | Texto aleatorio largo (firma las sesiones) |
| `OWNER_EMAILS` | Secret | Correo(s) Gmail del dueño, separados por coma |

URI de redirección autorizada en Google: `https://<tu-dominio>/auth/google/callback`.

Migraciones: `npm run db:migrate` (aplica `migrations/` a la D1 remota).
