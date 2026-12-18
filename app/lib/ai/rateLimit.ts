import { NextRequest } from "next/server";

// Best-effort in-memory rate limiter. getClientKey returns the same key
// regardless of which route calls it, by design: if these functions ever
// do run inside one shared process (self-hosting with `next start`, for
// example, which runs as a single long-lived Node process), every AI
// route draws from one combined budget rather than one each. That is as
// far as the guarantee goes, and it is NOT the same as a verified
// cross-route or cross-instance limit on Vercel specifically.
//
// Known limitations, both real and NOT fixed by this file:
// 1. This state lives in one serverless function instance's memory. It
//    resets on cold start and is not shared across concurrent instances
//    of the SAME route, so even a single route's limit is a soft speed
//    bump, not a hard guarantee.
// 2. On Vercel, each app/api/.../route.ts is deployed as its own,
//    separate serverless function with its own module instance (per
//    Vercel's own Functions documentation: a new invocation runs in a
//    function instance that Vercel may reuse for later invocations of
//    THAT function, which is a per-function property, not a cross-
//    function one). That means the Kubernetes and Dockerfile explain
//    routes almost certainly do NOT share this module's `buckets` map in
//    production, even though they call the exact same functions - each
//    gets its own independent ~8-per-5-minutes budget. Calling this a
//    single shared budget across routes, on Vercel, would be an
//    unverified claim. Treat the effective limit on Vercel as per-route,
//    per-instance; a real cross-route or cross-instance budget would
//    need a durable external store (e.g. Vercel KV / Upstash), which is
//    new infrastructure and intentionally out of scope here.

const WINDOW_MS = 5 * 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 8;

export function getClientKey(request: NextRequest): string {
  const forwardedFor = request.headers.get("x-forwarded-for");
  if (forwardedFor) return forwardedFor.split(",")[0].trim();
  return "unknown";
}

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
