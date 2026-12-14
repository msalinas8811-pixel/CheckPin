export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  // DOCS: R2Bucket;
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);

    if (url.pathname === "/api/health") {
      const r = await env.DB.prepare("SELECT count(*) AS tables FROM sqlite_master WHERE type='table'").first();
      return json({ ok: true, app: "CheckPin", db: r });
    }

    if (url.pathname === "/api/employees" && req.method === "GET") {
      const company = url.searchParams.get("company");
      if (!company) return json({ error: "company required" }, 400);
      const { results } = await env.DB.prepare(
        "SELECT id, code, full_name, position, status FROM employees WHERE company_id = ? ORDER BY full_name"
      ).bind(company).all();
      return json(results);
    }

    if (url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    return env.ASSETS.fetch(req);
  },
} satisfies ExportedHandler<Env>;
