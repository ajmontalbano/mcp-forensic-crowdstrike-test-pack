// Expected: one Gateway ID, _count=2, Phase contains request AND response.
// Counts are forensic records, not model prompts or distinct users.
LabSample = "summitstone-forensic-cql-v1"
| groupBy([GatewayRequestID], function=[count(), collect([Phase, ForensicCopyID, mcp_parse_status], limit=10)], limit=20)
