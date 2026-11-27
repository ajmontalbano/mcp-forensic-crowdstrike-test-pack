// Expected on sample-pair.ndjson: exactly ONE response event, not the request.
LabSample = "summitstone-forensic-cql-v1" Phase = "response" mcp_parse_status = "parsed"
| text:contains(string=mcp_resource_text, substring="@cloudflare/vitest-plugin")
| select([@timestamp, GatewayRequestID, ForensicCopyID, Phase, mcp_parse_status,
          mcp_resource_uri, mcp_resource_sha256, mcp_resource_text, mcp_user_attribution])
