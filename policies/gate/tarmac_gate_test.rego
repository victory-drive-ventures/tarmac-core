# SPDX-License-Identifier: Apache-2.0
package tarmac.gate_test

import rego.v1

import data.tarmac.gate

clean(action) := {
	"action": action,
	"connector": {"kind": "mcp", "id": "fs", "trust": "first_party"},
	"tool": "t",
	"taint_lineage": ["INTERNAL_VERIFIED"],
	"manifest_valid": true,
}

with_taint(action) := object.union(clean(action), {"taint_lineage": ["INTERNAL_VERIFIED", "UNTRUSTED_EXTERNAL"]})

with_trust(action, t) := object.union(clean(action), {"connector": {"kind": "mcp", "id": "x", "trust": t}})

status(inp) := s if {
	s := gate.decision.status with input as inp
}

status_strict(inp) := s if {
	s := gate.decision.status with input as inp with data.tarmac.profile.mode as "strict"
}

code(inp) := c if {
	c := gate.decision.reason_code with input as inp
}

code_strict(inp) := c if {
	c := gate.decision.reason_code with input as inp with data.tarmac.profile.mode as "strict"
}

# --- fail-closed input handling -------------------------------------------

test_missing_action_denied if {
	d := gate.decision with input as {"manifest_valid": true}
	d.status == "DENY"
	d.reason_code == "malformed_action"
	d.blast_radius == "HIGH"
}

test_non_string_action_denied if code(object.union(clean("mcp:read"), {"action": 42})) == "malformed_action"

test_null_action_denied if code(object.union(clean("mcp:read"), {"action": null})) == "malformed_action"

test_unknown_action_denied if code(clean("mcp:teleport")) == "malformed_action"

test_empty_input_denied if {
	d := gate.decision with input as {}
	d.allow == false
	d.status == "DENY"
}

test_manifest_missing_denied if {
	inp := object.remove(clean("mcp:read"), ["manifest_valid"])
	code(inp) == "manifest_invalid"
}

test_manifest_string_true_denied if code(object.union(clean("mcp:read"), {"manifest_valid": "true"})) == "manifest_invalid"

test_taint_not_array_treated_as_empty if {
	inp := object.union(clean("mcp:write"), {"taint_lineage": "UNTRUSTED_EXTERNAL"})
	status(inp) == "ALLOW"
}

test_bad_trust_value_is_unknown if {
	inp := with_trust("mcp:write", "root")
	code_strict(inp) == "strict_unknown_connector"
}

test_bad_profile_data_falls_back_to_baseline if {
	d := gate.decision with input as clean("mcp:egress") with data.tarmac.profile.mode as "lax"
	d.profile == "baseline"
	d.status == "ALLOW"
}

# --- baseline profile ------------------------------------------------------

test_read_allowed if {
	d := gate.decision with input as clean("mcp:read")
	d.allow
	d.status == "ALLOW"
	d.blast_radius == "NONE"
	d.profile == "baseline"
}

test_web_read_allowed_low if {
	d := gate.decision with input as clean("mcp:web_read")
	d.status == "ALLOW"
	d.reason_code == "web_read_taints_session"
}

test_write_clean_allowed if code(clean("mcp:write")) == "write_clean_lineage"

test_egress_clean_allowed if code(clean("mcp:egress")) == "egress_clean_lineage"

test_write_tainted_denied if {
	d := gate.decision with input as with_taint("mcp:write")
	d.status == "DENY"
	d.reason_code == "untrusted_lineage_blocks_sink"
	d.blast_radius == "CRITICAL"
}

test_egress_tainted_denied if code(with_taint("mcp:egress")) == "untrusted_lineage_blocks_sink"

test_read_tainted_still_allowed if status(with_taint("mcp:read")) == "ALLOW"

test_unmapped_denied if code(clean("mcp:unmapped")) == "unmapped_tool"

test_privileged_step_up if {
	d := gate.decision with input as clean("mcp:privileged")
	d.status == "STEP_UP"
	d.allow == false
	d.blast_radius == "MEDIUM"
}

test_osquery_select_allowed if code(clean("osquery:select")) == "read_only"

test_osquery_sensitive_step_up if code(clean("osquery:sensitive")) == "sensitive_table_requires_step_up"

test_osquery_mutation_denied if {
	d := gate.decision with input as clean("osquery:mutation")
	d.reason_code == "osquery_mutation"
	d.blast_radius == "CRITICAL"
}

test_third_party_write_baseline_allowed if status(with_trust("mcp:write", "third_party")) == "ALLOW"

# --- strict profile --------------------------------------------------------

test_strict_reports_profile if {
	d := gate.decision with input as clean("mcp:read") with data.tarmac.profile.mode as "strict"
	d.profile == "strict"
	d.status == "ALLOW"
}

test_strict_egress_step_up if code_strict(clean("mcp:egress")) == "strict_egress_requires_step_up"

test_strict_tainted_egress_still_denied if code_strict(with_taint("mcp:egress")) == "untrusted_lineage_blocks_sink"

test_strict_sensitive_table_denied if code_strict(clean("osquery:sensitive")) == "strict_sensitive_table"

test_strict_third_party_write_step_up if code_strict(with_trust("mcp:write", "third_party")) == "strict_third_party_write_requires_step_up"

test_strict_first_party_write_allowed if status_strict(clean("mcp:write")) == "ALLOW"

test_strict_unknown_connector_write_denied if code_strict(with_trust("mcp:write", "unknown")) == "strict_unknown_connector"

test_strict_unknown_connector_privileged_denied if code_strict(with_trust("mcp:privileged", "unknown")) == "strict_unknown_connector"

test_strict_unknown_connector_read_allowed if status_strict(with_trust("mcp:read", "unknown")) == "ALLOW"

test_strict_unknown_connector_select_allowed if status_strict(with_trust("osquery:select", "unknown")) == "ALLOW"

test_strict_mutation_still_denied if code_strict(clean("osquery:mutation")) == "osquery_mutation"
