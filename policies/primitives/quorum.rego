# SPDX-License-Identifier: Apache-2.0
# 2-of-3 quorum custody (hardware security key, endpoint TPM key, offline
# recovery key). Entrypoint tarmac/primitives/quorum/decision.
#
# Input (src/internal/cove/quorum-custody.ts QuorumFacts), assembled after each
# role's signature was verified against its one pinned key in TypeScript:
#   action          "routine" | "rotation" | "break_glass"
#   verified_roles  array of "hardware" | "tpm" | "recovery"
#   replaced_role   for a rotation: the role whose key is being replaced
#
# routine needs hardware + tpm. A rotation needs two roles other than the one
# being replaced, so a lost key never approves its own replacement.
package tarmac.primitives.quorum

import rego.v1

roles_all := {"hardware", "tpm", "recovery"}

roles := {r | some r in object.get(input, "verified_roles", []); r in roles_all} if {
	is_array(object.get(input, "verified_roles", null))
} else := set()

action := a if {
	a := object.get(input, "action", null)
	is_string(a)
} else := "invalid"

replaced := r if {
	r := object.get(input, "replaced_role", null)
	r in roles_all
} else := "invalid"

others := roles - {replaced}

result(allow, code) := {"allow": allow, "reason_code": code}

decision := result(true, "quorum_ok") if {
	action == "routine"
	{"hardware", "tpm"} & roles == {"hardware", "tpm"}
} else := result(false, "quorum_routine_needs_hardware_and_tpm") if {
	action == "routine"
} else := result(false, "quorum_unknown_action") if {
	action == "rotation"
	replaced == "invalid"
} else := result(true, "quorum_ok") if {
	action == "rotation"
	count(others) >= 2
} else := result(false, "quorum_replaced_role_cannot_approve") if {
	action == "rotation"
	replaced in roles
	count(roles) >= 2
} else := result(false, "quorum_below_threshold") if {
	action == "rotation"
} else := result(true, "quorum_ok") if {
	action == "break_glass"
	count(roles) >= 2
} else := result(false, "quorum_below_threshold") if {
	action == "break_glass"
} else := result(false, "quorum_unknown_action")
