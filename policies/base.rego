package mcp_shield.authz

# Aggregates reasons into a decision: any deny reason denies; otherwise any approval reason
# requires approval; otherwise allow. Reason codes are stable and used in audit logs and metrics.

default decision := "allow"

decision := "deny" if count(deny_reasons) > 0

decision := "require_approval" if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
}

result := {
	"decision": decision,
	"reasons": [r | some r in (deny_reasons | approval_reasons)],
}

agent := data.agents[input.identity.agent_id]

deny_reasons contains {"code": "AGENT_UNKNOWN", "message": "agent is not defined in agents.yaml"} if {
	not agent
}

deny_reasons contains {"code": "SERVER_NOT_ALLOWED", "message": "agent may not use this server"} if {
	agent
	not agent.servers[input.server]
}

deny_reasons contains {"code": "TOOL_NOT_ALLOWED", "message": "agent may not call this tool"} if {
	tools := agent.servers[input.server].tools
	not tools[input.tool]
}

deny_reasons contains {"code": "DETECTION_BLOCK", "message": "detection score at or above the block threshold"} if {
	input.detection.max_score >= data.thresholds.block
}

approval_reasons contains {"code": "DETECTION_WARN", "message": "detection score in the warning band"} if {
	input.detection.max_score >= data.thresholds.warn
	input.detection.max_score < data.thresholds.block
}
