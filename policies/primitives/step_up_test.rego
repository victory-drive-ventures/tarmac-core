# SPDX-License-Identifier: Apache-2.0
package tarmac.primitives.step_up_test

import rego.v1

import data.tarmac.primitives.step_up

ok := {"verified": true, "action_bound": true, "user_verified": true}

test_low_risk_needs_nothing if {
	d := step_up.decision with input as {"action": "mcp:read"}
	d.allow
	d.reason_code == "step_up_not_required"
}

test_high_risk_without_step_up_challenges if {
	d := step_up.decision with input as {"action": "mcp:egress"}
	not d.allow
	d.status == "STEP_UP"
}

test_high_risk_countersigned_allows if {
	d := step_up.decision with input as {"action": "mcp:privileged", "step_up": ok}
	d.allow
	d.reason_code == "step_up_countersigned"
}

test_wrong_action_denies if {
	d := step_up.decision with input as {"action": "osquery:mutation", "step_up": object.union(ok, {"action_bound": false})}
	d.status == "DENY"
}

test_presence_only_challenges if {
	d := step_up.decision with input as {"action": "mcp:egress", "step_up": object.union(ok, {"user_verified": false})}
	d.reason_code == "step_up_user_not_verified"
}

test_truthy_strings_do_not_count if {
	d := step_up.decision with input as {"action": "mcp:egress", "step_up": {"verified": "true", "action_bound": 1, "user_verified": true}}
	not d.allow
}

test_missing_or_wrong_type_action_denies if {
	every inp in [{}, {"action": null}, {"action": 7}, {"step_up": ok}] {
		d := step_up.decision with input as inp
		not d.allow
	}
}
