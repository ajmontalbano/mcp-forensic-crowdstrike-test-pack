// General JSON/SSE decoder retained for cross-checking the narrower fixture model.
function text(value, limit = 256) { return typeof value === "string" ? value.slice(0, limit) : ""; }

// Decode HTTP SSE framing, not arbitrary lines containing JSON. An unfinished
// final event is reported rather than represented as a complete exported message.
export function parseForensicPayload(body) {
  try { return { payload: JSON.parse(body), format: "json", malformedEvents: 0, incompleteEvents: 0, omittedEvents: 0 }; } catch { /* Try SSE. */ }
  const normalized = body.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  if (!/^(?:data|event|id|retry):|^:/m.test(normalized)) return null;
  const frames = normalized.split("\n\n");
  const tail = frames.pop();
  const messages = [];
  let malformedEvents = 0, omittedEvents = 0;
  for (const frame of frames) {
    const lines = frame.split("\n").filter(line => line === "data" || line.startsWith("data:"));
    if (!lines.length) continue;
    if (messages.length >= 256) { omittedEvents++; continue; }
    const data = lines.map(line => line === "data" ? "" : line.slice(5).replace(/^ /, "")).join("\n");
    if (!data || data === "[DONE]") continue;
    try { messages.push(JSON.parse(data)); } catch { malformedEvents++; }
  }
  return { payload: messages.length === 1 ? messages[0] : messages, format: "sse", malformedEvents,
    incompleteEvents: /^(?:data(?::|$))/m.test(tail || "") ? 1 : 0, omittedEvents };
}

export function returnedResources(payload) {
  const resources = [];
  const messages = Array.isArray(payload) ? payload : [payload];
  for (const message of messages) {
    for (const part of Array.isArray(message?.result?.content) ? message.result.content : []) {
      const resource = part?.resource;
      if (resource && typeof resource === "object") {
        resources.push({ uri: text(resource.uri, 2048), mimeType: text(resource.mimeType),
          ...(typeof resource.text === "string" ? { text: resource.text, bytes: new TextEncoder().encode(resource.text).length } : {}),
          binary: typeof resource.blob === "string" });
      }
    }
  }
  return resources;
}
