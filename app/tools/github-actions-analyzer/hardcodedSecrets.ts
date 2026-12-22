// The GitHub Actions analyzer's hardcoded-secret rule. It is kept apart from
// the component so that the AI explain route, which runs on the server, can
// refuse to send exactly what the analyzer warns about.
import { HardcodedSecret } from "@/app/lib/ai/hardcodedSecret";

// Returns `rawYaml` with `#` line comments removed, treating single- and
// double-quoted string content as opaque so a `#` inside a quoted value
// (e.g. a URL fragment) is never mistaken for a comment start. Scoped only
// for use by the hardcoded-secret detection below - this does not affect
// how the rest of analyzeGitHubActionsWorkflow parses or reads the workflow.
export function stripYamlComments(rawYaml: string): string {
  let result = "";
  let index = 0;

  while (index < rawYaml.length) {
    const char = rawYaml[index];

    if (char === '"' || char === "'") {
      const quote = char;
      let end = index + 1;

      while (end < rawYaml.length) {
        if (quote === '"' && rawYaml[end] === "\\") {
          end += 2;
          continue;
        }
        if (rawYaml[end] === quote) {
          if (quote === "'" && rawYaml[end + 1] === "'") {
            end += 2;
            continue;
          }
          end += 1;
          break;
        }
        end += 1;
      }

      result += rawYaml.slice(index, end);
      index = end;
      continue;
    }

    if (char === "#") {
      const newlineIndex = rawYaml.indexOf("\n", index);
      if (newlineIndex === -1) {
        break;
      }
      index = newlineIndex;
      continue;
    }

    result += char;
    index += 1;
  }

  return result;
}

export function findHardcodedSecrets(rawYaml: string): HardcodedSecret[] {
  const hardcodedSecretPattern =
    /(?:password\s*[:=]\s*["'][^"']+["']|token\s*[:=]\s*["'][^"']+["']|secret\s*[:=]\s*["'][^"']+["']|\$\{\{\s*secrets\.[A-Z0-9_]+\s*\}\}|(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b\s*[:=][^\n]*|ghp_[A-Za-z0-9]+)/gi;
  const secretDetectionText = stripYamlComments(rawYaml);

  return [...secretDetectionText.matchAll(hardcodedSecretPattern)]
    .filter(
      ([hit]) =>
        !/^\$\{\{\s*secrets\.[A-Z0-9_]+\s*\}\}$/i.test(hit) &&
        !(/^(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b/i.test(hit) && /secrets\.[A-Z0-9_]+/i.test(hit))
    )
    .map((match) => {
      const separator = /^ghp_/i.test(match[0]) ? -1 : match[0].search(/[:=]/);
      return separator === -1
        ? { text: secretDetectionText, keyIndex: null }
        : { text: secretDetectionText, keyIndex: match.index, valueIndex: match.index + separator + 1 };
    });
}
