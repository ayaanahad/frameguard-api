import { inspectUrl, validateTarget } from "./_lib/inspect.js";

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "GET") {
    return res.status(405).json({ success: false, error: "GET only" });
  }

  const { url } = req.query;
  if (!url) {
    return res.status(400).json({ success: false, error: "Missing URL" });
  }

  const v = validateTarget(url);
  if (!v.ok) {
    return res.status(400).json({ success: false, error: v.error });
  }

  const result = await inspectUrl(v.target.toString());

  // Edge-cache per URL (query string is part of the cache key) so repeated
  // checks neither re-invoke the function nor re-hit the target site.
  res.setHeader("Cache-Control", "public, s-maxage=300, stale-while-revalidate=600");
  return res.status(200).json(result);
}
