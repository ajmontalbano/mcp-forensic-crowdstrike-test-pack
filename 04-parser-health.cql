// Expected on sample-pair: ZERO events. Inspect @error fields as well.
// For derived controls, replace the LabSample value with the -controls value.
LabSample = "summitstone-forensic-cql-v1"
| case {
    mcp_parse_status != "parsed";
    @error = *;
  }
| select([@timestamp, GatewayRequestID, ForensicCopyID, Phase, mcp_parse_status, @error])
