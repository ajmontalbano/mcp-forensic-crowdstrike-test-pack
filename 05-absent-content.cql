// Expected: ZERO events. A hit means the sample/search scope is wrong.
LabSample = "summitstone-forensic-cql-v1" Phase = "response"
| text:contains(string=mcp_resource_text, substring="SUMMITSTONE-ABSENT-CONTROL-7C1B")
| select([GatewayRequestID, ForensicCopyID, Phase, mcp_resource_uri])
