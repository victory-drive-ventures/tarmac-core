# SPDX-License-Identifier: Apache-2.0
# Tarmac core gate: the single decision every connector call takes inside
# the enclave worker. Compiled to Wasm (entrypoint tarmac/gate/decision) by
# @airlock/tarmac's Rego pipeline and evaluated in-worker, offline.
#
# Conventions, shared with airlock-protocol's policies/airlock.rego:
#   - every field is read fail-closed with object.get, never trusted to exist;
#   - absence of untrusted taint is not trust: only named actions are allowed;
#   - the default decision is DENY / HIGH.
#
# The connector adapter (src/connectors) classifies a tool or osquery SQL
# statement onto one of a fixed set of action classes. Descriptions are never
# consulted -- they are attacker-controllable.
#
# Profiles: data.tarmac.profile.mode is baked into each compiled bundle
# ("baseline" or "strict"); a signed policy registry promotes one bundle or the
# other. Absent data means baseline.
package tarmac.gate

import rego.v1

known_actions := {
	"mcp:read",
	"mcp:web_read",
	"mcp:write",
	"mcp:egress",
	"mcp:privileged",
	"mcp:unmapped",
	"osquery:select",
	"osquery:sensitive",
	"osquery:mutation",
}

mode := m if {
	m := data.tarmac.profile.mode
	m in {"baseline", "strict"}
} else := "baseline"

strict if mode == "strict"

action := a if {
	a := object.get(input, "action", null)
	is_string(a)
}

valid_action if action in known_actions

taint := t if {
	t := object.get(input, "taint_lineage", [])
	is_array(t)
} else := []

untrusted if "UNTRUSTED_EXTERNAL" in taint

manifest_valid if object.get(input, "manifest_valid", false) == true

trust := t if {
	t := object.get(input, ["connector", "trust"], "unknown")
	t in {"first_party", "third_party", "unknown"}
} else := "unknown"

result(allow, status, code, reason, radius) := {
	"allow": allow,
	"status": status,
	"reason_code": code,
	"reason": reason,
	"blast_radius": radius,
	"profile": mode,
}

deny(code, reason, radius) := result(false, "DENY", code, reason, radius)

step_up(code, reason) := result(false, "STEP_UP", code, reason, "MEDIUM")

allow(code, reason, radius) := result(true, "ALLOW", code, reason, radius)

default decision := {
	"allow": false,
	"status": "DENY",
	"reason_code": "default_deny_unmatched",
	"reason": "No rule matched this request; denied by default.",
	"blast_radius": "HIGH",
	"profile": "baseline",
}

decision := deny("malformed_action", "Action is missing, not a string, or not a known action class.", "HIGH") if {
	not valid_action
} else := deny("manifest_invalid", "The connector manifest did not pass schema validation.", "HIGH") if {
	not manifest_valid
} else := deny("unmapped_tool", "Tool did not map onto any governed action class.", "HIGH") if {
	action == "mcp:unmapped"
} else := deny("osquery_mutation", "osquery statements must be read-only SELECTs.", "CRITICAL") if {
	action == "osquery:mutation"
} else := deny("untrusted_lineage_blocks_sink", "UNTRUSTED_EXTERNAL lineage cannot reach a write or egress sink.", "CRITICAL") if {
	action in {"mcp:write", "mcp:egress"}
	untrusted
} else := deny("strict_sensitive_table", "Strict profile: sensitive osquery tables are not readable from the enclave.", "HIGH") if {
	action == "osquery:sensitive"
	strict
} else := deny("strict_unknown_connector", "Strict profile: connectors of unknown provenance may only read.", "HIGH") if {
	strict
	trust == "unknown"
	not action in {"mcp:read", "mcp:web_read", "osquery:select"}
} else := step_up("privileged_requires_step_up", "Privileged change: a signed operator approval is required.") if {
	action == "mcp:privileged"
} else := step_up("sensitive_table_requires_step_up", "Sensitive osquery table: a signed operator approval is required.") if {
	action == "osquery:sensitive"
} else := step_up("strict_egress_requires_step_up", "Strict profile: every egress needs a signed operator approval.") if {
	action == "mcp:egress"
	strict
} else := step_up("strict_third_party_write_requires_step_up", "Strict profile: third-party writes need a signed operator approval.") if {
	action == "mcp:write"
	strict
	trust == "third_party"
} else := allow("read_only", "Read-only call.", "NONE") if {
	action in {"mcp:read", "osquery:select"}
} else := allow("web_read_taints_session", "Reads content others wrote; the session is now tainted.", "LOW") if {
	action == "mcp:web_read"
} else := allow("write_clean_lineage", "Write on a clean lineage.", "LOW") if {
	action == "mcp:write"
} else := allow("egress_clean_lineage", "Egress on a clean lineage.", "MEDIUM") if {
	action == "mcp:egress"
}
