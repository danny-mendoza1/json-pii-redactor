type JsonPrimitive = string | number | boolean | null;
type JsonObject = { [key: string]: JsonValue };
type JsonArray = JsonValue[];
type JsonValue = JsonPrimitive | JsonObject | JsonArray;

export interface RedactionOptions {
  // Provide your own string or update this to a function to increase the robustness of
  // how the replacement logic is handled
  redactionPlaceholder?: string;
}

export function redactPayload(
  data: JsonValue,
  blockedKeys: Set<string>,
  options: RedactionOptions = {},
): void {
  const placeholder = options.redactionPlaceholder ?? "[REDACTED]";

  function redactRecursive(value: JsonValue, depth: number): void {
    // Handle arrays in-place
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== null && typeof item === "object") {
          redactRecursive(item, depth + 1);
        }
      }
      return;
    }

    // Handle objects in-place
    if (typeof value === "object" && value !== null) {
      // Type assertion needed for mutation, but we know this is safe
      const obj = value as JsonObject;

      for (const key of Object.keys(obj)) {
        if (blockedKeys.has(key)) {
          // Redact the value, destroying the sensitive data
          obj[key] = placeholder;
        } else if (obj[key] !== null && typeof obj[key] === "object") {
          // Recurse into non-blocked nested objects
          redactRecursive(obj[key], depth + 1);
        }
      }
    }
  }

  redactRecursive(data, 0);
}
