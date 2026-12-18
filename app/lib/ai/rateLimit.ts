// Best-effort in-memory rate limiter for the AI explain route.
//
// Known limitation: this state lives in one serverless function instance's
// memory. It resets on cold start and is not shared across concurrent
// instances, so it is a soft speed bump, not a hard guarantee. A durable
// limiter (e.g. Vercel KV / Upstash) would need its own infrastructure
// decision and is intentionally out of scope for this feature.

const WINDOW_MS = 5 * 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 8;

type Bucket = { count: number; windowStart: number };

const buckets = new Map<string, Bucket>();

export function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const bucket = buckets.get(key);

  if (!bucket || now - bucket.windowStart > WINDOW_MS) {
    buckets.set(key, { count: 1, windowStart: now });
    return true;
  }

  if (bucket.count >= MAX_REQUESTS_PER_WINDOW) {
    return false;
  }

  bucket.count += 1;
  return true;
}
