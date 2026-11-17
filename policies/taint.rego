package mcp_shield.authz

# Information-flow rules. Session taint labels: private_data, untrusted_content.
# Tools without declared labels ("unlabeled") are treated as potential egress.

is_egress if "egress" in input.labels

is_egress if "unlabeled" in input.labels

deny_reasons contains {
	"code": "TAINT_EGRESS_BLOCKED",
	"message": "egress blocked: session holds both private data and untrusted content",
} if {
	is_egress
	"private_data" in input.session.taint
	"untrusted_content" in input.session.taint
}

deny_reasons contains {
	"code": "TAINT_DERIVED_EGRESS",
	"message": "egress blocked: arguments derive from private data in a session with untrusted content",
} if {
	is_egress
	input.session.data_derived_from_private
	"untrusted_content" in input.session.taint
}
