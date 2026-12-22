// IAM wildcard matching for actions and ARNs: "*" matches any run of
// characters (including none), "?" matches exactly one. Iterative, linear
// backtracking on the last "*"; no regular expressions are built from input.

function fold(value: string, caseInsensitive: boolean): string {
  return caseInsensitive ? value.toLowerCase() : value;
}

export function globMatches(pattern: string, text: string, caseInsensitive = true): boolean {
  const p = fold(pattern, caseInsensitive);
  const t = fold(text, caseInsensitive);
  let pi = 0;
  let ti = 0;
  let starAt = -1;
  let resumeAt = 0;

  while (ti < t.length) {
    if (pi < p.length && (p[pi] === "?" || p[pi] === t[ti])) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === "*") {
      starAt = pi;
      resumeAt = ti;
      pi += 1;
    } else if (starAt !== -1) {
      pi = starAt + 1;
      resumeAt += 1;
      ti = resumeAt;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "*") pi += 1;
  return pi === p.length;
}

export function hasWildcard(value: string): boolean {
  return value.includes("*") || value.includes("?");
}

// Whether every string matched by `inner` is also matched by `outer`.
// `inner`'s own wildcards are treated as tokens: an outer "*" may absorb
// any of them, an outer "?" may stand only for one literal character or an
// inner "?", and an outer literal must meet the same literal. This never
// answers "covers" when it does not (it can answer "does not cover" for a
// few equivalent pattern pairs, which only keeps a finding in place).
export function globCovers(outer: string, inner: string, caseInsensitive = true): boolean {
  const p = fold(outer, caseInsensitive);
  const t = fold(inner, caseInsensitive);
  const memo = new Map<number, boolean>();

  const match = (pi: number, ti: number): boolean => {
    const key = pi * (t.length + 1) + ti;
    const cached = memo.get(key);
    if (cached !== undefined) return cached;

    let result: boolean;
    if (pi === p.length) {
      result = ti === t.length;
    } else if (p[pi] === "*") {
      result = match(pi + 1, ti) || (ti < t.length && match(pi, ti + 1));
    } else if (ti === t.length) {
      result = false;
    } else if (p[pi] === "?") {
      result = t[ti] !== "*" && match(pi + 1, ti + 1);
    } else {
      result = t[ti] !== "*" && t[ti] !== "?" && p[pi] === t[ti] && match(pi + 1, ti + 1);
    }
    memo.set(key, result);
    return result;
  };

  // Bounded: actions and ARNs are short, and the input size is capped.
  if (p.length > 512 || t.length > 512) return false;
  return match(0, 0);
}
