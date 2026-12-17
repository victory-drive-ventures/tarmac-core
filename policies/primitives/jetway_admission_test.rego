# SPDX-License-Identifier: Apache-2.0
package tarmac.primitives.jetway_test

import rego.v1

import data.tarmac.primitives.jetway

ok(action) := {
	"frame_valid": true,
	"tool": "fs.read",
	"action": action,
	"visa": {"bound": true, "covers": true, "code": "visa_bound"},
	"reef": {"evaluated": true, "origin": "trusted/internal", "verified": true},
}

untrusted(action) := object.union(ok(action), {"reef": {"evaluated": true, "origin": "untrusted/external", "verified": true}})

test_trusted_read_admitted_low if {
	d := jetway.decision with input as ok("mcp:read")
	d.allow == true
	d.status == "ALLOW"
	d.blast_radius == "LOW"
	d.profile == "jetway"
}

test_trusted_write_admitted_medium if {
	d := jetway.decision with input as ok("mcp:write")
	d.status == "ALLOW"
	d.blast_radius == "MEDIUM"
}

test_untrusted_read_admitted if {
	d := jetway.decision with input as untrusted("mcp:web_read")
	d.status == "ALLOW"
}

test_untrusted_blocks_every_guarded_sink if {
	every a in jetway.guarded_sinks {
		d := jetway.decision with input as untrusted(a)
		d.status == "DENY"
		d.reason_code == "reef_untrusted_blocks_sink"
		d.blast_radius == "CRITICAL"
	}
}

test_missing_reef_origin_counts_untrusted if {
	d := jetway.decision with input as json.patch(ok("mcp:egress"), [{"op": "remove", "path": "/reef/origin"}])
	d.reason_code == "reef_untrusted_blocks_sink"
}

test_unmapped_denied if {
	d := jetway.decision with input as ok("mcp:unmapped")
	d.reason_code == "unmapped_action"
}

# --- fail-closed input handling -------------------------------------------

test_empty_input_denied if {
	d := jetway.decision with input as {}
	d.status == "DENY"
	d.reason_code == "jetway_frame_invalid"
}

test_frame_valid_must_be_true_not_truthy if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"frame_valid": "true"})
	d.reason_code == "jetway_frame_invalid"
}

test_unknown_action_denied if {
	d := jetway.decision with input as ok("mcp:teleport")
	d.reason_code == "jetway_frame_invalid"
}

test_action_wrong_type_denied if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"action": 7})
	d.reason_code == "jetway_frame_invalid"
}

test_visa_missing_denied if {
	d := jetway.decision with input as object.remove(ok("mcp:read"), ["visa"])
	d.reason_code == "visa_not_bound"
	d.reason == "No Visa bound by a DPoP proof (visa_missing)."
}

test_visa_code_wrong_type_falls_back if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"visa": {"bound": false, "code": 3}})
	d.reason == "No Visa bound by a DPoP proof (visa_missing)."
}

test_visa_unbound_reports_code if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"visa": {"bound": false, "covers": true, "code": "dpop_replay"}})
	d.reason_code == "visa_not_bound"
	d.reason == "No Visa bound by a DPoP proof (dpop_replay)."
}

test_visa_scope_missing_denied if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"visa": {"bound": true, "covers": false}})
	d.reason_code == "visa_scope_missing"
}

test_reef_not_evaluated_denied if {
	d := jetway.decision with input as object.remove(ok("mcp:read"), ["reef"])
	d.reason_code == "reef_not_evaluated"
}

test_reef_evaluated_null_denied if {
	d := jetway.decision with input as object.union(ok("mcp:read"), {"reef": {"evaluated": null, "origin": "trusted/internal"}})
	d.reason_code == "reef_not_evaluated"
}
