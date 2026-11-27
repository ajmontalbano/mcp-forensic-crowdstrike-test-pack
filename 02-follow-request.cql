// Expected: TWO events, exactly one request and one response.
// Replace this lab ID with the ID from 01-find-content.cql for another sample.
LabSample = "summitstone-forensic-cql-v1" GatewayRequestID = "32b6589e88000395b77e2ae400000001"
| select([@timestamp, GatewayRequestID, ForensicCopyID, Phase, mcp_parse_status,
          mcp_method, mcp_tool, mcp_path, mcp_commit, mcp_resource_uri, mcp_resource_sha256])
