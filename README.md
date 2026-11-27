# CrowdStrike forensic content-search acceptance pack

- **Objective:** Find a returned file by its contents, then inspect its paired tool request in CrowdStrike NextGen SIEM / LogScale.
- **Status:** Native CQL is a candidate; compilation, ingestion, and query results have not been validated in CrowdStrike.
- **Evidence:** One retained fictional Summit & Stone exchange, captured November 25, 2026. No new live capture is required.
- **Next gate:** A CrowdStrike operator runs the parser and acceptance queries in an isolated test destination and records the results.

## Files and provenance

This standalone public pack contains: `sample-pair.ndjson`, `derived-controls.ndjson`, `expected-results.json`, `SHA256SUMS.json`, this guide, the candidate `parser.cql`, and five numbered queries. The scripts in `scripts/` check it from the repository root using Node.js 22 or newer. No dependencies, GitHub authentication, Cloudflare account, CrowdStrike credentials, or live capture are needed for local checks.

The two sample lines preserve six source fields exactly: `Datetime`, `ForensicCopyID`, `GatewayRequestID`, `Payload`, `Phase`, and `TriggeredRuleID`. `Headers`, `AccountID`, and unknown outer fields are removed; `LabSample` is added. The original base64 payload, JSON request, SSE framing, response metadata, and file text remain unchanged. This is a sanitized outer envelope, not a byte-identical raw batch or a general-purpose sanitizer.

The six controls are explicitly derived/synthetic, with distinct IDs and `LabSample` ending in `-controls`. They are not additional captured exchanges. The manifest lists payload digests and expected statuses. The sum file covers every other bundle file, not itself.

The original source repository is a private fictional lab. Its name/ref in these captured payloads identifies the test input; you do not need access to it. All sample bytes and expected results needed for this offline exercise are included here. Do not replace these with customer captures or upload real forensic records to this public repository.

## Exact expected investigation

| Check | Expected |
| --- | --- |
| Input | 2 events: 1 request + 1 response, 2 distinct forensic copy IDs |
| Pair key | `32b6589e88000395b77e2ae400000001` |
| Content-only search | `@cloudflare/vitest-plugin`: **1 response**; absent from request arguments |
| Requested tool/path | `get_file_contents` / `package.json` |
| Repository/ref | `ajmontalbano/summitstone` / `3632acfccc06305643fc23752018c4747ba38b99` |
| Returned text | **2,692 UTF-8 bytes**, including original whitespace |
| Git blob SHA-1 | `3aa5164838007aa6d72369e349b4079c9db52fb0` |
| Text SHA-256 | Exact value in `expected-results.json`; compare to `mcp_resource_sha256` |
| Request pivot | **2 events**, both phases; do not retain the response-only filter |
| Pair health | **0** parser-health events; also inspect parser test warnings/errors |
| Absent marker | `SUMMITSTONE-ABSENT-CONTROL-7C1B`: **0** hits |
| Initiating user / original prompt | Unverified / not captured; no user identity inferred |

The returned URI is `repo://ajmontalbano/summitstone/sha/3632acfccc06305643fc23752018c4747ba38b99/contents/package.json`.

Git's blob hash is SHA-1 of `blob <UTF-8 byte count>\0<file bytes>`, not SHA-1 of just the text. CQL computes the simpler text SHA-256 for a destination comparison. Do not substitute character length for UTF-8 byte length or claim Git hash validation from `text:length()`.

## Local verification

Download the ZIP for the selected GitHub revision and extract it, or clone that revision. From the extracted repository root:

```sh
npm run lint
npm test
```

The checker validates sample decoding, pairing, hashes, content-only/absent-marker expectations, derived controls, forbidden outer fields, unchanged CQL/reference regex, and file checksums. It also compares the samples to the included general SSE decoder. **It does not execute CQL or simulate CrowdStrike ingestion.**

## CrowdStrike operator runbook — not yet run

1. **Create an isolated test destination.** Use an operator-authorized test repository/data source, supported parser editor, and sample ingestion path for your tenant. Record the tenant/product version, parser name, and event limits. This pack grants no access or product entitlement and does not assume the production integration's field mapping.
2. **Test the parser before import.** Paste `parser.cql` into a new test parser. Submit each line of `sample-pair.ndjson` as one event, not the entire NDJSON file as one raw event. Resolve compilation errors and save a separate revised copy; retain the candidate for comparison. Required fields are `GatewayRequestID`, `ForensicCopyID`, `Phase`, `mcp_parse_status`; request tool/path/ref; response URI, decoded text, and text SHA-256. Both phases must survive.
3. **Check time handling.** Original event timestamps are **November 25, 2026, 22:07:05Z and 22:07:06Z**. Use **22:06:50–22:07:20 UTC** on that date when querying imported samples. Check old-event/retention restrictions before ingesting. If a sandbox cannot retain the original date, record an explicit copy with adjusted timestamps and a distinct sample label, and adjust all query filters; do not silently rewrite the evidence sample. If parsing at query time instead, the search time range must include the original ingest time too.
4. **Import exactly the 2 baseline lines once**, using the new parser only on this test source. Confirm two stored events before interpreting an empty search as a negative result. Preserve original `@rawstring` in this isolated sample test; the candidate is not a scrubber for arbitrary production raw events.
5. **Run queries 01–05.** Search returned text, pivot by exact Gateway ID, inspect both phases and requested file, count copies, check errors, and check the absent marker. Require **1 / 2 / one group with count 2 and both phases / 0 / 0** respectively. Compare destination text SHA-256 with the manifest. Export the returned text without formatting and independently verify UTF-8 length and Git blob SHA if a complete byte-level destination claim is required.
6. **Test controls separately** in the parser editor, or ingest the six lines with the `-controls` sample filter. Four malformed/unsupported payloads should remain visible with `unsupported_or_invalid_payload` or a visible parser error, not disappear. `request-only` parses but has no response; it must not be called a complete exchange. The synthetic slot-zero Unicode resource parses; `Café 🎿` is **10 UTF-8 bytes**, not its character count. Record any differences in base64/UTF-8/error handling. A missing event is a failed visibility check even if a parser test reports an error.
7. **Record results and clean up.** Retain parser revision, exact queries, event counts, UTC range, hash comparison, control outcomes, warnings, and operator/date. Mark each gate pass/fail/blocked. Remove the test source/events/parser according to tenant policy, or retain them in the isolated lab destination; leave production parser/routing unchanged.

## Deliberately bounded candidate

- **Framing:** JSON requests; responses containing one complete SSE `data:` line, optionally preceded by `event: message`. Multiline `data:`, multiple events, partial frames, other event headers, HTTP envelopes, binary resources, and large-body limits need separate parser work and destination tests. Unsupported input is intended to remain visible rather than appear successfully parsed.
- **Extraction:** Checks resource slot 1, then slot 0. It does not enumerate arbitrary resource arrays, decode nested binary/base64 attachments, or fetch resource URLs. The lab decoder supports more SSE variants than this native candidate.
- **Compatibility:** Documentation-reviewed function signatures are not compilation proof. CQL engine/version, field flattening, missing-field behavior, parse warnings, UTF-8 hash encoding, event truncation, and derived error handling must be checked in the destination.
- **Interpretation:** Gateway request ID pairs these copied phases only. Neither timestamps, presenter login, JSON-RPC ID, shared credentials, nor a successful file read establishes initiating-user identity or onward-model delivery. Tool arguments are not the original user/model prompt. The sample does not establish production capture completeness.

## CQL references

- [Base64 decoding](https://library.humio.com/crowdstrike-query-language/functions-base64decode.html)
- [JSON parsing](https://library.humio.com/crowdstrike-query-language/functions-parsejson.html)
- [Regex framing](https://library.humio.com/crowdstrike-query-language/functions-regex.html)
- [Timestamp parsing](https://library.humio.com/crowdstrike-query-language/functions-parsetimestamp.html)
- [Dynamic field lookup](https://library.humio.com/crowdstrike-query-language/functions-getfield.html)
- [Content filter](https://library.humio.com/crowdstrike-query-language/functions-text-contains.html)
- [Text SHA-256](https://library.humio.com/crowdstrike-query-language/functions-crypto-sha256.html)
- [Grouping](https://library.humio.com/crowdstrike-query-language/functions-groupby.html) and [collecting](https://library.humio.com/crowdstrike-query-language/functions-collect.html)
