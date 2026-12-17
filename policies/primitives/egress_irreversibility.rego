# SPDX-License-Identifier: Apache-2.0
# Irreversibility guardrails for Jetway egress. Entrypoint
# tarmac/primitives/egress_irreversibility/decision.
#
# Friction scales with how hard an action is to undo. A reversible draft
# passes. An irreversible external commit (wire transfer, external email,
# production deploy, bulk delete) that leaves loopback must name a recipient
# the signed consortium directory lists as verified, and the operator must
# have seen a side-by-side confirmation diff and acknowledged it, and waited
# at least the category's minimum dwell. Airlock's risk-scaled escalation
# dwell (escalation_dwell_decision) applies on top; this is the floor.
#
# Input (src/internal/beacon/consortium-directory.ts EgressFacts):
#   action.reversibility    "reversible_draft" | "irreversible_external_commit"
#   action.category         "wire_transfer" | "external_email" | "production_deploy" | "bulk_delete" | other string
#   egress.leaves_loopback  bool
#   directory.status        "verified" | "revoked" | "unknown" (from the verified directory)
#   brief.side_by_side      bool   the confirmation showed before / after side by side
#   brief.diff_ack          bool   the operator acknowledged that diff
#   brief.dwell_ms          number time from brief shown to approval
package tarmac.primitives.egress_irreversibility

import rego.v1

min_dwell_ms := {
	"wire_transfer": 30000,
	"bulk_delete": 20000,
	"production_deploy": 15000,
	"external_email": 10000,
}

default_dwell_ms := 10000

str(path) := v if {
	v := object.get(input, path, "")
	is_string(v)
} else := ""

flag(path) if object.get(input, path, false) == true

reversibility := str(["action", "reversibility"])

category := str(["action", "category"])

required_dwell := object.get(min_dwell_ms, category, default_dwell_ms)

dwell := d if {
	d := object.get(input, ["brief", "dwell_ms"], -1)
	is_number(d)
} else := -1

leaves := object.get(input, ["egress", "leaves_loopback"], true) != false

result(allow, status, code, friction) := {"allow": allow, "status": status, "reason_code": code, "friction": friction}

decision := result(false, "DENY", "egress_reversibility_unknown", "blocked") if {
	not reversibility in {"reversible_draft", "irreversible_external_commit"}
} else := result(true, "ALLOW", "egress_reversible_draft", "none") if {
	reversibility == "reversible_draft"
} else := result(false, "DENY", "egress_recipient_revoked", "blocked") if {
	leaves
	str(["directory", "status"]) == "revoked"
} else := result(false, "DENY", "egress_recipient_unverified", "blocked") if {
	leaves
	str(["directory", "status"]) != "verified"
} else := result(false, "CHALLENGE_REQUIRED", "egress_side_by_side_required", "brief") if {
	not flag(["brief", "side_by_side"])
} else := result(false, "CHALLENGE_REQUIRED", "egress_diff_not_acknowledged", "brief") if {
	not flag(["brief", "diff_ack"])
} else := result(false, "CHALLENGE_REQUIRED", "egress_dwell_too_short", "brief") if {
	dwell < required_dwell
} else := result(true, "ALLOW", "egress_irreversible_confirmed", "brief")
