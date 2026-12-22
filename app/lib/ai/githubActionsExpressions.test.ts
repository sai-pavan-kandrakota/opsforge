import { describe, expect, it } from "vitest";

import { expressionResultLiterals, neutralizeSafeSecretNames } from "./githubActionsExpressions";

describe("neutralizeSafeSecretNames", () => {
  it("leaves everything except the AWS secret name untouched", () => {
    const input = "run: deploy --env ${{ vars.ENVIRONMENT }} --token ${{ secrets.PROD_TOKEN }}";
    expect(neutralizeSafeSecretNames(input)).toBe(input);
  });

  it("neutralizes the name only inside a context reference", () => {
    expect(neutralizeSafeSecretNames("T: ${{ secrets.AWS_SECRET_ACCESS_KEY }}")).not.toMatch(/aws_secret/i);

    for (const input of ["AWS_SECRET_ACCESS_KEY: x", "T: ${{ 'AWS_SECRET_ACCESS_KEY' }}"]) {
      expect(neutralizeSafeSecretNames(input)).toBe(input);
    }
  });
});

describe("expressionResultLiterals", () => {
  it("returns literals the expression can evaluate to", () => {
    expect(expressionResultLiterals("${{ 'a' }}")).toEqual(["a"]);
    expect(expressionResultLiterals("${{ secrets.X || 'b' }}")).toEqual(["b"]);
    expect(expressionResultLiterals("${{ (inputs.x && 'c') || 'd' }}")).toEqual(["c", "d"]);
  });

  it("ignores literals that are only compared against", () => {
    expect(
      expressionResultLiterals("${{ github.ref == 'refs/heads/main' && secrets.A || secrets.B }}")
    ).toEqual([]);
  });
});
