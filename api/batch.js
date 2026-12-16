import { inspectUrl, validateTarget } from "./_lib/inspect.js";

const MAX_URLS = 25;
const CONCURRENCY = 10;
const PER_URL_TIMEOUT_MS = 6000;

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") {
    return res.status(405).json({ success: false, error: "POST only" });
  }

  const urls = Array.isArray(req.body?.urls) ? req.body.urls : null;
  if (!urls || urls.length === 0) {
    return res
      .status(400)
      .json({ success: false, error: 'Body must be {"urls": ["https://…", …]}' });
  }
  if (urls.length > MAX_URLS) {
    return res
      .status(400)
      .json({ success: false, error: `At most ${MAX_URLS} urls per call` });
  }

  // Small worker pool: results keep the order of the input urls.
  const results = new Array(urls.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(CONCURRENCY, urls.length) }, async () => {
      while (next < urls.length) {
        const i = next++;
        const v = validateTarget(urls[i]);
        results[i] = v.ok
          ? await inspectUrl(v.target.toString(), PER_URL_TIMEOUT_MS)
          : {
              success: false,
              url: String(urls[i]),
              finalUrl: null,
              httpStatus: 0,
              canEmbed: true,
              reason: "invalid_url",
              confidence: "none",
              error: v.error,
            };
      }
    })
  );

  return res.status(200).json({ success: true, count: results.length, results });
}
