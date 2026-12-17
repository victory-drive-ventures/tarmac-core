# SPDX-License-Identifier: Apache-2.0
# Step-up: a high-risk action needs a WebAuthn passkey counter-signature
# bound to that exact action, on top of an admitted Jetway frame.
# Entrypoint tarmac/primitives/step_up/decision.
#
# Input (src/primitives/step-up.ts StepUpPolicyInput), assembled after the
# assertion was verified in TypeScript (Rego verifies no signatures):
#   action                 string  the frame's action class
#   step_up.verified       bool    verifyStepUp returned ok
#   step_up.action_bound   bool    the counter-signature's digest is this action's
#   step_up.user_verified  bool    the authenticator set UV (biometric / PIN)
#
# Fail-closed: fields are read with object.get and must be exactly true.
package tarmac.primitives.step_up

import rego.v1

high_risk := {"mcp:privileged", "mcp:egress", "osquery:mutation"}

action := a if {
	a := object.get(input, "action", null)
	is_string(a)
} else := "invalid"

verified if object.get(input, ["step_up", "verified"], false) == true

action_bound if object.get(input, ["step_up", "action_bound"], false) == true

user_verified if object.get(input, ["step_up", "user_verified"], false) == true

result(allow, status, code, reason) := {
	"allow": allow,
	"status": status,
	"reason_code": code,
	"reason": reason,
	"blast_radius": "HIGH",
	"profile": "step_up",
}

decision := result(false, "DENY", "step_up_action_invalid", "No action class to evaluate.") if {
	action == "invalid"
} else := result(true, "ALLOW", "step_up_not_required", "Action is not high-risk.") if {
	not action in high_risk
} else := result(false, "STEP_UP", "step_up_required", "High-risk action needs a passkey counter-signature.") if {
	not verified
} else := result(false, "DENY", "step_up_not_action_bound", "The counter-signature was made for a different action.") if {
	not action_bound
} else := result(false, "STEP_UP", "step_up_user_not_verified", "The passkey proved presence but not user verification.") if {
	not user_verified
} else := result(true, "ALLOW", "step_up_countersigned", "Passkey counter-signature bound to this action.")
