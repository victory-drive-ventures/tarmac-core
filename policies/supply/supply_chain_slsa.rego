# SPDX-License-Identifier: Apache-2.0
# Supply-chain perimeter: a dependency, MCP server or model weight is admitted
# only with verified SLSA Build Level 3 provenance for its exact digest, no
# VEX statement saying an exploited vulnerability affects it, and a 30-day
# cooling period since publication. Entrypoint tarmac/supply/slsa/decision.
#
# A hardware security-key override (user-verified, bound to the artifact digest)
# can waive the cooling period, missing L3 provenance and non-exploited
# "affected" / "under_investigation" VEX statements. It never waives a
# provenance subject that names a different digest or an exploited, affected
# vulnerability.
#
# Input (signatures are verified in TypeScript before this runs):
#   now                                 RFC 3339 time (supplied by the host; no clock here)
#   artifact.kind                       "dependency" | "mcp_server" | "model_weight"
#   artifact.digest                     lowercase SHA-256 hex
#   artifact.published_at               RFC 3339
#   artifact.provenance.verified        bool
#   artifact.provenance.slsa_level      number
#   artifact.provenance.subject_digest  SHA-256 hex the provenance names
#   artifact.vex                        array of {cve, status, exploited}
#   override.verified, override.user_verified, override.hardware   bool
#   override.artifact_digest            SHA-256 hex
package tarmac.supply.slsa

import rego.v1

kinds := {"dependency", "mcp_server", "model_weight"}

cooling_ns := ((30 * 24) * 3600) * 1000000000

str(path) := v if {
	v := object.get(input, path, "")
	is_string(v)
} else := ""

flag(path) if object.get(input, path, false) == true

hex64(path) if regex.match(`^[0-9a-f]{64}$`, str(path))

ns(path) := t if {
	t := time.parse_rfc3339_ns(str(path))
} else := -1

digest := str(["artifact", "digest"])

vex := v if {
	v := object.get(input, ["artifact", "vex"], [])
	is_array(v)
} else := [{"status": "malformed", "exploited": true}]

exploited_affected if {
	some s in vex
	not is_object(s)
}

exploited_affected if {
	some s in vex
	is_object(s)
	object.get(s, "status", "") in {"affected", "malformed"}
	object.get(s, "exploited", true) != false
}

affected_or_open if {
	some s in vex
	is_object(s)
	object.get(s, "status", "") in {"affected", "under_investigation"}
}

unknown_vex_status if {
	some s in vex
	is_object(s)
	not object.get(s, "status", "") in {"affected", "not_affected", "fixed", "under_investigation"}
}

l3 if {
	flag(["artifact", "provenance", "verified"])
	level := object.get(input, ["artifact", "provenance", "slsa_level"], 0)
	is_number(level) # a string "3" would otherwise compare above every number
	level >= 3
}

subject_mismatch if {
	object.get(input, ["artifact", "provenance"], null) != null
	str(["artifact", "provenance", "subject_digest"]) != digest
}

cooling if ns(["now"]) - ns(["artifact", "published_at"]) < cooling_ns

override_ok if {
	flag(["override", "verified"])
	flag(["override", "user_verified"])
	flag(["override", "hardware"])
	str(["override", "artifact_digest"]) == digest
}

result(allow, status, code) := {"allow": allow, "status": status, "reason_code": code, "overridden": false}

waived(code) := {"allow": true, "status": "ALLOW", "reason_code": code, "overridden": true}

decision := result(false, "DENY", "slsa_unknown_artifact_kind") if {
	not str(["artifact", "kind"]) in kinds
} else := result(false, "DENY", "slsa_artifact_digest_missing") if {
	not hex64(["artifact", "digest"])
} else := result(false, "DENY", "slsa_clock_missing") if {
	ns(["now"]) < 0
} else := result(false, "DENY", "slsa_published_at_missing") if {
	ns(["artifact", "published_at"]) < 0
} else := result(false, "DENY", "slsa_provenance_subject_mismatch") if {
	subject_mismatch
} else := result(false, "DENY", "vex_exploited_affected") if {
	exploited_affected
} else := result(false, "DENY", "vex_status_unknown") if {
	unknown_vex_status
} else := waived("slsa_override_hardware_key") if {
	override_ok
	any_waivable
} else := result(false, "DENY", "slsa_provenance_below_l3") if {
	not l3
} else := result(false, "DENY", "vex_affected_not_exploited") if {
	affected_or_open
} else := result(false, "DENY", "slsa_cooling_period") if {
	cooling
} else := result(true, "ALLOW", "slsa_ok")

any_waivable if not l3

any_waivable if affected_or_open

any_waivable if cooling
