# SPDX-License-Identifier: Apache-2.0
package tarmac.primitives.quorum_test

import rego.v1

import data.tarmac.primitives.quorum

d(i) := r if {
	r := quorum.decision with input as i
}

test_routine_hardware_and_tpm if d({"action": "routine", "verified_roles": ["hardware", "tpm"]}).reason_code == "quorum_ok"

test_routine_all_three if d({"action": "routine", "verified_roles": ["hardware", "tpm", "recovery"]}).allow

test_routine_recovery_cannot_stand_in if d({"action": "routine", "verified_roles": ["tpm", "recovery"]}).reason_code == "quorum_routine_needs_hardware_and_tpm"

test_routine_one_role if not d({"action": "routine", "verified_roles": ["hardware"]}).allow

test_routine_duplicate_role_counts_once if not d({"action": "routine", "verified_roles": ["tpm", "tpm"]}).allow

test_routine_unknown_role_ignored if not d({"action": "routine", "verified_roles": ["tpm", "yubikey"]}).allow

test_roles_not_a_list if not d({"action": "routine", "verified_roles": "hardware,tpm"}).allow

test_lost_hardware_rotated_by_tpm_and_recovery if d({"action": "rotation", "replaced_role": "hardware", "verified_roles": ["tpm", "recovery"]}).reason_code == "quorum_ok"

test_replaced_role_cannot_approve if d({"action": "rotation", "replaced_role": "hardware", "verified_roles": ["hardware", "tpm"]}).reason_code == "quorum_replaced_role_cannot_approve"

test_rotation_one_role if d({"action": "rotation", "replaced_role": "tpm", "verified_roles": ["recovery"]}).reason_code == "quorum_below_threshold"

test_rotation_without_replaced_role if d({"action": "rotation", "verified_roles": ["tpm", "recovery"]}).reason_code == "quorum_unknown_action"

test_rotation_bad_replaced_role if d({"action": "rotation", "replaced_role": "admin", "verified_roles": ["tpm", "recovery", "hardware"]}).reason_code == "quorum_unknown_action"

test_break_glass_any_two if d({"action": "break_glass", "verified_roles": ["recovery", "hardware"]}).allow

test_break_glass_one if d({"action": "break_glass", "verified_roles": ["recovery"]}).reason_code == "quorum_below_threshold"

test_unknown_action if d({"action": "approve_all", "verified_roles": ["hardware", "tpm", "recovery"]}).reason_code == "quorum_unknown_action"

test_empty_input if d({}).reason_code == "quorum_unknown_action"

test_action_not_string if not d({"action": 1, "verified_roles": ["hardware", "tpm"]}).allow
