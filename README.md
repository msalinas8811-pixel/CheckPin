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
Cada push a `main` despliega con GitHub Actions. Requiere los secretos del repo
`CLOUDFLARE_API_TOKEN` (plantilla "Edit Cloudflare Workers") y `CLOUDFLARE_ACCOUNT_ID`.

## Estado
`public/index.html` es el prototipo (datos en localStorage). El siguiente paso es conectarlo a la API/D1.
