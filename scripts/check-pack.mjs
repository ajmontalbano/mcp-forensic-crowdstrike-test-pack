import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { SAMPLE, NEEDLE, GATEWAY, BLOB_SHA, SSE_PATTERN, referenceDecode, sanitizeKnownPair } from "./fixture-model.mjs";
import { parseForensicPayload, returnedResources } from "./sse.mjs";

const directory = resolve(process.argv[2] || ".");
const json = async name => JSON.parse(await readFile(resolve(directory, name), "utf8"));
const lines = async name => (await readFile(resolve(directory, name), "utf8")).trim().split(/\r?\n/).map(line => JSON.parse(line));
const sha256 = data => createHash("sha256").update(data).digest("hex");
let checks = 0;
const check = (name, fn) => { fn(); ++checks; console.log("PASS " + name); };

try {
  const records = await lines("sample-pair.ndjson");
  const manifest = await json("expected-results.json");
  const sums = await json("SHA256SUMS.json");
  for (const [name, expected] of Object.entries(sums)) {
    assert.match(name, /^(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/);
    assert.ok(name.split("/").every(part => part !== "." && part !== ".."));
    assert.equal(sha256(await readFile(resolve(directory, name))), expected, `Bundle checksum mismatch: ${name}`);
  }
  check("all bundle file checksums", () => assert.ok(Object.keys(sums).length >= 10));
  check("exact pair, phases and unique copy IDs", () => {
    assert.equal(records.length, 2);
    assert.deepEqual(records.map(r => r.Phase).sort(), ["request", "response"]);
    assert.equal(new Set(records.map(r => r.ForensicCopyID)).size, 2);
    assert.ok(records.every(r => r.GatewayRequestID === GATEWAY && r.LabSample === SAMPLE));
  });
  const request = referenceDecode(records.find(r => r.Phase === "request"));
  const response = referenceDecode(records.find(r => r.Phase === "response"));
  check("content-only positive and absent-marker negative", () => {
    assert.equal(records.filter(r => referenceDecode(r).resource?.text?.includes(NEEDLE)).length, 1);
    assert.equal(JSON.stringify(request.arguments).includes(NEEDLE), false);
    assert.ok(!response.resource.text.includes("SUMMITSTONE-ABSENT-CONTROL-7C1B"));
  });
  check("pinned requested file, URI, UTF-8 bytes and both hashes", () => {
    assert.equal(request.tool, "get_file_contents");
    assert.equal(request.arguments.owner, "ajmontalbano");
    assert.equal(request.arguments.repo, "summitstone");
    assert.equal(request.arguments.path, "package.json");
    assert.equal(response.fileBytes, 2692);
    assert.equal(response.gitBlobSha, BLOB_SHA);
    assert.equal(response.textSha256, manifest.file.textSha256);
    assert.equal(response.resource.uri, `repo://ajmontalbano/summitstone/sha/${request.arguments.sha}/contents/package.json`);
    assert.deepEqual(request.arguments, manifest.request);
  });
  check("sanitized envelope and fail-closed secret/duplicate guards", () => {
    assert.deepEqual(sanitizeKnownPair(records), records);
    for (const r of records) assert.deepEqual(Object.keys(r).sort(), ["LabSample", "Datetime", "ForensicCopyID", "GatewayRequestID", "Payload", "Phase", "TriggeredRuleID"].sort());
    assert.throws(() => sanitizeKnownPair([...records, records[0]]));
    const tainted = structuredClone(records);
    const req = tainted.find(r => r.Phase === "request");
    const message = JSON.parse(Buffer.from(req.Payload, "base64").toString("utf8"));
    message.authorization = "synthetic-no-credential";
    req.Payload = Buffer.from(JSON.stringify(message)).toString("base64");
    assert.throws(() => sanitizeKnownPair(tainted));
  });
  check("shared lab decoder independently recovers exact resource", () => {
    const decoded = parseForensicPayload(Buffer.from(records.find(r => r.Phase === "response").Payload, "base64").toString("utf8"));
    const resources = returnedResources(decoded?.payload);
    assert.ok(resources.some(r => r.text === response.resource.text && r.bytes === 2692));
  });
  const parser = await readFile(resolve(directory, "parser.cql"), "utf8");
  check("candidate/reference regex stays identical (not CQL execution)", () => assert.ok(parser.includes('regex('+JSON.stringify(SSE_PATTERN)+', field=mcp_wire, flags="")')));
  const controls = await lines("derived-controls.ndjson");
  check("six controls retain labels and expected reference statuses", () => {
    assert.equal(controls.length, 6);
    for (const c of controls) {
      assert.equal(c.LabSample, SAMPLE + "-controls");
      assert.equal(referenceDecode(c).status, manifest.controls.find(m => m.name === c.LabControl).expectedStatus);
    }
    assert.equal(controls.filter(c => c.LabControl === "request-only").length, 1);
    assert.equal(controls.filter(c => c.GatewayRequestID === "derived-request-only" && c.Phase === "response").length, 0);
    assert.equal(referenceDecode(controls.find(c => c.LabControl === "unicode-resource-slot-zero")).fileBytes, 10);
  });
  check("manifest preserves CQL and identity boundaries", () => {
    assert.equal(manifest.status, "locally-verified-crowdstrike-unvalidated");
    assert.ok(records.every(r => referenceDecode(r).status === "parsed" && referenceDecode(r).identity === "unverified" && referenceDecode(r).originalPrompt === "not_captured"));
    assert.equal(manifest.contentSearchHits, 1);
    assert.equal(manifest.followRequestHits, 2);
  });
  console.log(`${checks} local checks passed; CrowdStrike compilation/import/query execution NOT performed.`);
} catch (error) {
  console.error("FAIL local pack validation: " + error.message);
  process.exitCode = 1;
}
