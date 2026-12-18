import { describe, expect, it } from "vitest";

import { checkRateLimit } from "./rateLimit";

describe("checkRateLimit", () => {
  it("allows requests under the limit and blocks once the limit is hit", () => {
    const key = `test-key-${Math.random()}`;

    for (let i = 0; i < 8; i += 1) {
      expect(checkRateLimit(key)).toBe(true);
    }

    expect(checkRateLimit(key)).toBe(false);
  });

  it("tracks separate keys independently", () => {
    const keyA = `test-key-a-${Math.random()}`;
    const keyB = `test-key-b-${Math.random()}`;

    for (let i = 0; i < 8; i += 1) {
      checkRateLimit(keyA);
    }

    expect(checkRateLimit(keyA)).toBe(false);
    expect(checkRateLimit(keyB)).toBe(true);
  });
});
