export default function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.status(200).json({
    name: "FrameGuard API",
    status: "running",
    endpoints: {
      check: "GET /api/check?url=https://example.com",
      batch: 'POST /api/batch  {"urls": ["https://example.com", "..."]}',
    },
  });
}
