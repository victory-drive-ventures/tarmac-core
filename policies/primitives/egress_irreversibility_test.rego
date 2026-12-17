# SPDX-License-Identifier: Apache-2.0
package tarmac.primitives.egress_irreversibility_test

import rego.v1

import data.tarmac.primitives.egress_irreversibility as ei

d(i) := r if {
	r := ei.decision with input as i
}

wire(brief) := d({
	"action": {"reversibility": "irreversible_external_commit", "category": "wire_transfer"},
	"egress": {"leaves_loopback": true},
	"directory": {"status": "verified"},
	"brief": brief,
})

good := {"side_by_side": true, "diff_ack": true, "dwell_ms": 30000}

test_draft_passes_without_friction if {
	r := d({"action": {"reversibility": "reversible_draft"}})
	r.allow
	r.friction == "none"
}

test_unknown_reversibility if d({"action": {"category": "wire_transfer"}}).reason_code == "egress_reversibility_unknown"

test_no_input if d({}).status == "DENY"

test_wire_confirmed if wire(good).reason_code == "egress_irreversible_confirmed"

test_wire_dwell_floor if wire(object.union(good, {"dwell_ms": 29999})).reason_code == "egress_dwell_too_short"

test_dwell_not_a_number if wire(object.union(good, {"dwell_ms": "30000"})).reason_code == "egress_dwell_too_short"

test_no_side_by_side if wire({"diff_ack": true, "dwell_ms": 60000}).reason_code == "egress_side_by_side_required"

test_no_ack if wire({"side_by_side": true, "diff_ack": "yes", "dwell_ms": 60000}).reason_code == "egress_diff_not_acknowledged"

test_email_floor_is_lower if {
	r := d({"action": {"reversibility": "irreversible_external_commit", "category": "external_email"}, "egress": {"leaves_loopback": true}, "directory": {"status": "verified"}, "brief": object.union(good, {"dwell_ms": 10000})})
	r.allow
}

test_unknown_category_uses_default_floor if {
	r := d({"action": {"reversibility": "irreversible_external_commit", "category": "fax"}, "egress": {"leaves_loopback": false}, "brief": object.union(good, {"dwell_ms": 9999})})
	r.reason_code == "egress_dwell_too_short"
}

test_revoked_recipient if d({"action": {"reversibility": "irreversible_external_commit", "category": "external_email"}, "egress": {"leaves_loopback": true}, "directory": {"status": "revoked"}, "brief": good}).reason_code == "egress_recipient_revoked"

test_unlisted_recipient if d({"action": {"reversibility": "irreversible_external_commit", "category": "external_email"}, "egress": {"leaves_loopback": true}, "brief": good}).reason_code == "egress_recipient_unverified"

test_missing_loopback_flag_counts_as_leaving if d({"action": {"reversibility": "irreversible_external_commit", "category": "bulk_delete"}, "brief": good}).reason_code == "egress_recipient_unverified"

test_loopback_flag_not_bool_counts_as_leaving if d({"action": {"reversibility": "irreversible_external_commit", "category": "bulk_delete"}, "egress": {"leaves_loopback": "no"}, "brief": good}).reason_code == "egress_recipient_unverified"

test_local_bulk_delete_skips_directory if d({"action": {"reversibility": "irreversible_external_commit", "category": "bulk_delete"}, "egress": {"leaves_loopback": false}, "brief": object.union(good, {"dwell_ms": 20000})}).allow

test_reversibility_not_string if d({"action": {"reversibility": ["reversible_draft"]}}).reason_code == "egress_reversibility_unknown"
