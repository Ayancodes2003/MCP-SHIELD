package mcp_shield.authz

# Per-tool argument constraints (agents.yaml -> data.agents) and the destructive-action rule.

tool_rule := agent.servers[input.server].tools[input.tool]

has_arg(name) if name in object.keys(input.arguments)

# max/min imply the argument is required: an omitted limit must not mean "unlimited".
arg_violation contains [name, "required argument is missing"] if {
	some name, rule in tool_rule.args
	rule.required
	not has_arg(name)
}

arg_violation contains [name, "numeric argument is required"] if {
	some name, rule in tool_rule.args
	rule.max
	not has_arg(name)
}

arg_violation contains [name, "numeric argument is required"] if {
	some name, rule in tool_rule.args
	rule.min
	not has_arg(name)
}

arg_violation contains [name, "value must be a number"] if {
	some name, rule in tool_rule.args
	object.get(rule, "max", null) != null
	has_arg(name)
	not is_number(input.arguments[name])
}

arg_violation contains [name, "value must be a number"] if {
	some name, rule in tool_rule.args
	object.get(rule, "min", null) != null
	has_arg(name)
	not is_number(input.arguments[name])
}

arg_violation contains [name, "value exceeds the maximum"] if {
	some name, rule in tool_rule.args
	value := input.arguments[name]
	is_number(value)
	value > rule.max
}

arg_violation contains [name, "value is below the minimum"] if {
	some name, rule in tool_rule.args
	value := input.arguments[name]
	is_number(value)
	value < rule.min
}

arg_violation contains [name, "value is not one of the allowed values"] if {
	some name, rule in tool_rule.args
	rule.enum
	has_arg(name)
	not input.arguments[name] in rule.enum
}

# Recipients: strict addr-spec only, split on commas, semicolons and whitespace.
arg_violation contains [name, "must be a string or list of strings"] if {
	some name, rule in tool_rule.args
	rule.email_domains
	has_arg(name)
	value := input.arguments[name]
	not is_string(value)
	not is_array(value)
}

arg_violation contains [name, "must be a string or list of strings"] if {
	some name, rule in tool_rule.args
	rule.email_domains
	some v in input.arguments[name]
	is_array(input.arguments[name])
	not is_string(v)
}

arg_violation contains [name, "recipient is not an allowed address"] if {
	some name, rule in tool_rule.args
	rule.email_domains
	some token in recipients(name)
	not valid_recipient(token, rule.email_domains)
}

recipients(name) := [t |
	some v in as_list(input.arguments[name])
	is_string(v)
	some t in regex.split(`[,;\s]+`, v)
	t != ""
]

as_list(x) := [x] if is_string(x)

as_list(x) := x if is_array(x)

valid_recipient(token, domains) if {
	regex.match(`^[^@\s,;<>"']+@[^@\s,;<>"']+$`, token)
	domain := lower(split(token, "@")[1])
	domain in {lower(d) | some d in domains}
}

# Paths are normalised by the gateway (input.normalized) before comparison; wildcards are rejected.
arg_violation contains [name, "path must be a string"] if {
	some name, rule in tool_rule.args
	rule.path_roots
	has_arg(name)
	not is_string(input.arguments[name])
}

arg_violation contains [name, "wildcards are not allowed"] if {
	some name, rule in tool_rule.args
	rule.path_roots
	value := input.arguments[name]
	is_string(value)
	regex.match(`[*?]`, value)
}

arg_violation contains [name, "wildcards are not allowed"] if {
	some name, rule in tool_rule.args
	rule.path_roots
	regex.match(`[*?]`, input.normalized[name])
}

arg_violation contains [name, "path is outside the allowed roots"] if {
	some name, rule in tool_rule.args
	rule.path_roots
	value := input.arguments[name]
	is_string(value)
	normalized := input.normalized[name]
	not path_allowed(normalized, rule.path_roots)
}

arg_violation contains [name, "path is outside the allowed roots"] if {
	some name, rule in tool_rule.args
	rule.path_roots
	is_string(input.arguments[name])
	not input.normalized[name]
}

path_allowed(path, roots) if {
	some root in roots
	path == trim_right(root, "/")
}

path_allowed(path, roots) if {
	some root in roots
	startswith(path, concat("", [trim_right(root, "/"), "/"]))
}

deny_reasons contains {"code": "ARG_NOT_ALLOWED", "message": sprintf("argument '%s' is not permitted for this tool", [name])} if {
	allowed := tool_rule.allowed_args
	some name, _ in input.arguments
	not name in allowed
}

deny_reasons contains {"code": "ARG_CONSTRAINT_VIOLATED", "message": sprintf("argument '%s': %s", [name, why])} if {
	some [name, why] in arg_violation
}

approval_reasons contains {"code": "DESTRUCTIVE_REQUIRES_APPROVAL", "message": "destructive tools always require approval"} if {
	"destructive" in input.labels
}
