// Offline reference model for the included fictional lab fixtures.
import { createHash } from "node:crypto";

export const SAMPLE = "summitstone-forensic-cql-v1";
export const NEEDLE = "@cloudflare/vitest-plugin";
export const GATEWAY = "32b6589e88000395b77e2ae400000001";
export const BLOB_SHA = "3aa5164838007aa6d72369e349b4079c9db52fb0";
export const SSE_PATTERN = "^(?:event: message\\r?\\n)?data: (?<mcp_json>[^\\r\\n]+)\\r?\\n\\r?\\n$";
const hash = (value, algorithm = "sha256") => createHash(algorithm).update(value).digest("hex");

// Reference model of the deliberately narrow candidate. This is NOT a CQL
// interpreter, compiler, or compatibility test. CrowdStrike remains a test gate.
export function referenceDecode(record) {
  const result = { status: "unsupported_or_invalid_payload", identity: "unverified", originalPrompt: "not_captured" };
  if (typeof record.Payload !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(record.Payload)) return result;
  let wire, message;
  try {
    wire = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(record.Payload, "base64"));
    const json = record.Phase === "request" && /^\s*\{/.test(wire) ? wire
      : record.Phase === "response" ? new RegExp(SSE_PATTERN).exec(wire)?.groups?.mcp_json : null;
    if (!json) return result;
    message = JSON.parse(json);
  } catch { return result; }
  if (message?.jsonrpc !== "2.0") return result;
  const parts = message?.result?.content;
  const resource = parts?.[1]?.type === "resource" ? parts[1].resource : parts?.[0]?.type === "resource" ? parts[0].resource : null;
  return { ...result, status: "parsed", method: message.method, tool: message.params?.name,
    arguments: message.params?.arguments, resource,
    ...(typeof resource?.text === "string" ? { fileBytes: Buffer.byteLength(resource.text), textSha256: hash(resource.text), gitBlobSha: hash(Buffer.concat([Buffer.from(`blob ${Buffer.byteLength(resource.text)}\0`), Buffer.from(resource.text)]), "sha1") } : {}) };
}

export function sanitizeKnownPair(records) {
  const pair = records.filter(record => record.GatewayRequestID === GATEWAY);
  if (pair.length !== 2 || pair.filter(r => r.Phase === "request").length !== 1 || pair.filter(r => r.Phase === "response").length !== 1) throw Error("Known pair missing or duplicated.");
  const request = referenceDecode(pair.find(r => r.Phase === "request"));
  const response = referenceDecode(pair.find(r => r.Phase === "response"));
  if (request.tool !== "get_file_contents" || request.arguments?.path !== "package.json"
      || request.arguments?.sha !== "3632acfccc06305643fc23752018c4747ba38b99"
      || response.fileBytes !== 2692 || response.gitBlobSha !== BLOB_SHA
      || !response.resource.text.includes(NEEDLE) || JSON.stringify(request.arguments).includes(NEEDLE)) throw Error("Known file baseline did not match.");
  return pair.sort((a, b) => a.Phase.localeCompare(b.Phase)).map(record => {
    const decoded = Buffer.from(record.Payload, "base64").toString("utf8");
    // Fail closed instead of trying to scrub secrets while claiming identical bytes.
    if (/github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._~-]+|-----BEGIN [A-Z ]*PRIVATE KEY|"(?:authorization|cookie|password|access_token|client_secret)"\s*:/i.test(decoded)) throw Error("Payload requires manual security review.");
    return { LabSample: SAMPLE, ...Object.fromEntries(["Datetime", "ForensicCopyID", "GatewayRequestID", "Payload", "Phase", "TriggeredRuleID"].map(key => [key, record[key]])) };
  });
}
