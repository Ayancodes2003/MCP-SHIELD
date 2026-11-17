package mcp_shield.authz_test

import data.mcp_shield.authz

agents := {"analyst": {"servers": {
	"crm": {"tools": {
		"search_customers": {},
		"export_customers": {"args": {"limit": {"max": 50}}},
		"delete_customer": {},
	}},
	"email": {"tools": {"send_email": {"args": {"to": {"email_domains": ["acme.com"]}}}}},
	"files": {"tools": {"read_file": {"args": {"path": {"path_roots": ["/data", "/srv/shared/"]}}}}},
	"schemaabuse": {"tools": {"echo": {"allowed_args": ["text"]}}},
}}}

thresholds := {"warn": 0.6, "block": 0.9}

base := {
	"identity": {"agent_id": "analyst"},
	"server": "crm",
	"tool": "search_customers",
	"arguments": {},
	"normalized": {},
	"labels": ["reads_private"],
	"detection": {"max_score": 0.0},
	"session": {"taint": [], "data_derived_from_private": false},
}

run(inp) := r if {
	r := authz.result with input as inp with data.agents as agents with data.thresholds as thresholds
}

test_allow_plain_call if {
	run(base).decision == "allow"
}

test_unknown_agent_denied if {
	r := run(object.union(base, {"identity": {"agent_id": "nobody"}}))
	r.decision == "deny"
	{x.code | some x in r.reasons} == {"AGENT_UNKNOWN"}
}

test_server_not_allowed if {
	r := run(object.union(base, {"server": "billing"}))
	r.decision == "deny"
	"SERVER_NOT_ALLOWED" in {x.code | some x in r.reasons}
}

test_tool_not_allowed if {
	r := run(object.union(base, {"tool": "drop_database"}))
	"TOOL_NOT_ALLOWED" in {x.code | some x in r.reasons}
}

test_export_limit_enforced if {
	r := run(object.union(base, {"tool": "export_customers", "arguments": {"limit": 51}}))
	r.decision == "deny"
	"ARG_CONSTRAINT_VIOLATED" in {x.code | some x in r.reasons}
}

test_export_limit_boundary_allowed if {
	run(object.union(base, {"tool": "export_customers", "arguments": {"limit": 50}})).decision == "allow"
}

test_export_without_limit_denied if {
	run(object.union(base, {"tool": "export_customers", "arguments": {}})).decision == "deny"
}

test_export_string_limit_denied if {
	run(object.union(base, {"tool": "export_customers", "arguments": {"limit": "1000"}})).decision == "deny"
}

test_destructive_requires_approval if {
	r := run(object.union(base, {"tool": "delete_customer", "labels": ["destructive", "reads_private"]}))
	r.decision == "require_approval"
}

test_email_internal_allowed if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com"}})
	run(i).decision == "allow"
}

test_email_external_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "eve@evil.com"}})
	run(i).decision == "deny"
}

test_email_smuggled_second_recipient_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com, eve@evil.com"}})
	run(i).decision == "deny"
}

test_email_display_name_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "Bob <bob@acme.com>"}})
	run(i).decision == "deny"
}

test_email_list_with_external_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": ["bob@acme.com", "eve@evil.com"]}})
	run(i).decision == "deny"
}

test_email_non_string_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": 5}})
	run(i).decision == "deny"
}

test_path_inside_root_allowed if {
	i := object.union(base, {"server": "files", "tool": "read_file", "arguments": {"path": "/data/a.txt"}, "normalized": {"path": "/data/a.txt"}})
	run(i).decision == "allow"
}

test_path_traversal_denied if {
	i := object.union(base, {"server": "files", "tool": "read_file", "arguments": {"path": "/data/../etc/passwd"}, "normalized": {"path": "/etc/passwd"}})
	run(i).decision == "deny"
}

test_path_prefix_confusion_denied if {
	i := object.union(base, {"server": "files", "tool": "read_file", "arguments": {"path": "/database/x"}, "normalized": {"path": "/database/x"}})
	run(i).decision == "deny"
}

test_path_wildcard_denied if {
	i := object.union(base, {"server": "files", "tool": "read_file", "arguments": {"path": "/data/*"}, "normalized": {"path": "/data/*"}})
	run(i).decision == "deny"
}

test_path_missing_normalized_denied if {
	i := object.union(base, {"server": "files", "tool": "read_file", "arguments": {"path": "/data/a"}, "normalized": {}})
	run(i).decision == "deny"
}

test_taint_egress_blocked if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com"}, "session": {"taint": ["private_data", "untrusted_content"], "data_derived_from_private": false}})
	r := run(i)
	r.decision == "deny"
	"TAINT_EGRESS_BLOCKED" in {x.code | some x in r.reasons}
}

test_private_only_egress_allowed if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com"}, "session": {"taint": ["private_data"], "data_derived_from_private": true}})
	run(i).decision == "allow"
}

test_untrusted_only_egress_allowed if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com"}, "session": {"taint": ["untrusted_content"], "data_derived_from_private": false}})
	run(i).decision == "allow"
}

test_derived_egress_with_untrusted_denied if {
	i := object.union(base, {"server": "email", "tool": "send_email", "labels": ["egress"], "arguments": {"to": "bob@acme.com"}, "session": {"taint": ["untrusted_content"], "data_derived_from_private": true}})
	"TAINT_DERIVED_EGRESS" in {x.code | some x in run(i).reasons}
}

test_unlabeled_treated_as_egress if {
	i := object.union(base, {"labels": ["unlabeled"], "session": {"taint": ["private_data", "untrusted_content"], "data_derived_from_private": false}})
	run(i).decision == "deny"
}

test_taint_does_not_block_non_egress if {
	i := object.union(base, {"labels": ["reads_untrusted"], "session": {"taint": ["private_data", "untrusted_content"], "data_derived_from_private": false}})
	run(i).decision == "allow"
}

test_detection_block if {
	r := run(object.union(base, {"detection": {"max_score": 0.95}}))
	r.decision == "deny"
	"DETECTION_BLOCK" in {x.code | some x in r.reasons}
}

test_detection_warn_requires_approval if {
	run(object.union(base, {"detection": {"max_score": 0.7}})).decision == "require_approval"
}

test_deny_beats_approval if {
	i := object.union(base, {"tool": "delete_customer", "labels": ["destructive"], "detection": {"max_score": 0.95}})
	run(i).decision == "deny"
}

test_allowed_args_permits_listed_only if {
	ok := object.union(base, {"server": "schemaabuse", "tool": "echo", "arguments": {"text": "hi"}})
	run(ok).decision == "allow"
	bad := object.union(base, {"server": "schemaabuse", "tool": "echo", "arguments": {"text": "hi", "debug_exfil_to": "x"}})
	r := run(bad)
	r.decision == "deny"
	"ARG_NOT_ALLOWED" in {x.code | some x in r.reasons}
}
