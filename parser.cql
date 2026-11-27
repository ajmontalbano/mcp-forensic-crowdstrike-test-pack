// CANDIDATE ONLY: documentation-reviewed, not compiled or executed in CrowdStrike.
// Input: one SANITIZED JSON forensic record per event; not a JSON array/batch.
// Scope: JSON requests and exactly one complete, single-data-line SSE response.
// This is a fixture decoder, not a production parser or a credential scrubber.
parseJson(field=@rawstring)
| parseTimestamp(field=Datetime)
| mcp_parse_status := "unsupported_or_invalid_payload"
| mcp_user_attribution := "unverified"
| mcp_original_prompt := "not_captured"
| base64Decode(field=Payload, as=mcp_wire, charset="UTF-8")
| case {
    Phase = "request"
      | mcp_wire = /^\s*\{/
      | mcp_json := mcp_wire;
    Phase = "response"
      | regex("^(?:event: message\\r?\\n)?data: (?<mcp_json>[^\\r\\n]+)\\r?\\n\\r?\\n$", field=mcp_wire, flags="");
    *;
  }
| case {
    mcp_json = *
      | parseJson(field=mcp_json, prefix="mcp.");
    *;
  }
| case {
    mcp.jsonrpc = "2.0"
      | mcp_parse_status := "parsed";
    *;
  }
| getField(source="mcp.method", as=mcp_method)
| getField(source="mcp.params.name", as=mcp_tool)
| getField(source="mcp.params.arguments.path", as=mcp_path)
| getField(source="mcp.params.arguments.sha", as=mcp_commit)
| case {
    mcp.result.content[1].type = "resource"
      | getField(source="mcp.result.content[1].resource.text", as=mcp_resource_text)
      | getField(source="mcp.result.content[1].resource.uri", as=mcp_resource_uri);
    mcp.result.content[0].type = "resource"
      | getField(source="mcp.result.content[0].resource.text", as=mcp_resource_text)
      | getField(source="mcp.result.content[0].resource.uri", as=mcp_resource_uri);
    *;
  }
| case {
    mcp_resource_text = *
      | crypto:sha256(field=mcp_resource_text, as=mcp_resource_sha256);
    *;
  }
| drop([mcp_wire, mcp_json])
