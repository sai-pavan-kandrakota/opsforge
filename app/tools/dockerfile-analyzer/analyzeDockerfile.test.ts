import { describe, expect, it } from "vitest";

import { analyzeDockerfile } from "./ClientComponent";

const dockerfileWithoutUser = `FROM node:20-alpine
WORKDIR /app
COPY . .
RUN npm ci
CMD ["node", "server.js"]`;

describe("analyzeDockerfile (deterministic analyzer)", () => {
  it("produces findings and severities independent of any AI feature", () => {
    const first = analyzeDockerfile(dockerfileWithoutUser);
    const second = analyzeDockerfile(dockerfileWithoutUser);

    // Calling it twice must be identical - nothing about this function
    // depends on network state, API keys, or AI availability.
    expect(second).toEqual(first);

    const userFinding = first.find((finding) => finding.title === "No USER instruction configured");
    expect(userFinding).toBeDefined();
    expect(userFinding?.severity).toBe("WARNING");
  });
});
