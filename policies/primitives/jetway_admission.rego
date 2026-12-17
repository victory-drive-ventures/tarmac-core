# SPDX-License-Identifier: Apache-2.0
# Jetway admission: the decision every tool-invocation frame takes before a
# Jetway may execute it. Entrypoint tarmac/primitives/jetway/decision.
#
# Input (src/primitives/jetway.ts JetwayPolicyInput), assembled after the
# cryptographic checks ran in TypeScript (Rego verifies no signatures):
#   frame_valid  bool    the frame passed schema validation
#   action       string  the frame's action class
#   visa.bound   bool    a Visa verified AND a DPoP proof bound to its cnf.jkt
#   visa.covers  bool    the Visa's scope names this tool or action class
#   reef.evaluated bool  Reef evaluation ran over the payload's lineage
#   reef.origin  string  "trusted/internal" | "untrusted/external"
#
# Fail-closed: every field is read with object.get and must be exactly
# true / a known value; anything else denies. The rules are ordered: the
# first failing precondition is the reported reason. decideJetway() in
# TypeScript states the same rules; test/primitives-policy.test.ts pins the
# compiled Wasm against it.
package tarmac.primitives.jetway

import rego.v1

guarded_sinks := {"mcp:write", "mcp:egress", "mcp:privileged", "osquery:mutation"}

known_actions := {
	"mcp:read", "mcp:web_read", "mcp:write", "mcp:egress", "mcp:privileged",
	"mcp:unmapped", "osquery:select", "osquery:sensitive", "osquery:mutation",
}

frame_valid if object.get(input, "frame_valid", false) == true

visa_bound if object.get(input, ["visa", "bound"], false) == true

visa_covers if object.get(input, ["visa", "covers"], false) == true

reef_evaluated if object.get(input, ["reef", "evaluated"], false) == true

reef_trusted if object.get(input, ["reef", "origin"], "") == "trusted/internal"

action := a if {
	a := object.get(input, "action", null)
	a in known_actions
} else := "invalid"

guarded if action in guarded_sinks

visa_code := c if {
	c := object.get(input, ["visa", "code"], "visa_missing")
	is_string(c)
} else := "visa_missing"

result(allow, code, reason, radius) := {
	"allow": allow,
	"status": status(allow),
	"reason_code": code,
	"reason": reason,
	"blast_radius": radius,
	"profile": "jetway",
}

status(true) := "ALLOW"

status(false) := "DENY"

decision := result(false, "jetway_frame_invalid", "Jetway frame failed schema validation.", "HIGH") if {
	not frame_valid
} else := result(false, "jetway_frame_invalid", "Jetway frame failed schema validation.", "HIGH") if {
	action == "invalid"
} else := result(false, "visa_not_bound", sprintf("No Visa bound by a DPoP proof (%s).", [visa_code]), "HIGH") if {
	not visa_bound
} else := result(false, "visa_scope_missing", "The Visa's scope does not cover this tool or action.", "HIGH") if {
	not visa_covers
} else := result(false, "reef_not_evaluated", "Reef taint evaluation did not run.", "HIGH") if {
	not reef_evaluated
} else := result(false, "unmapped_action", "Unmapped tools never run through a Jetway.", "HIGH") if {
	action == "mcp:unmapped"
} else := result(false, "reef_untrusted_blocks_sink", "Untrusted/external lineage cannot reach a write, egress or privileged sink.", "CRITICAL") if {
	not reef_trusted
	guarded
} else := result(true, "jetway_admitted", "Frame valid, Visa bound by DPoP and in scope, Reef evaluated.", "MEDIUM") if {
	guarded
} else := result(true, "jetway_admitted", "Frame valid, Visa bound by DPoP and in scope, Reef evaluated.", "LOW")
