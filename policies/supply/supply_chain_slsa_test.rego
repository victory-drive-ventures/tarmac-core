# SPDX-License-Identifier: Apache-2.0
package tarmac.supply.slsa_test

import rego.v1

import data.tarmac.supply.slsa

dg := concat("", ["ab", "cd", "ef", "01", "23", "45", "67", "89", "ab", "cd", "ef", "01", "23", "45", "67", "89", "ab", "cd", "ef", "01", "23", "45", "67", "89", "ab", "cd", "ef", "01", "23", "45", "67", "89"])

other := concat("", ["00", substring(dg, 2, 62)])

prov := {"verified": true, "slsa_level": 3, "subject_digest": dg}

art(extra) := object.union({"kind": "dependency", "digest": dg, "published_at": "2026-10-01T00:00:00Z", "provenance": prov, "vex": []}, extra)

key := {"verified": true, "user_verified": true, "hardware": true, "artifact_digest": dg}

d(a) := r if {
	r := slsa.decision with input as {"now": "2026-12-15T00:00:00Z", "artifact": a}
}

dk(a, o) := r if {
	r := slsa.decision with input as {"now": "2026-12-15T00:00:00Z", "artifact": a, "override": o}
}

test_ok if d(art({})).reason_code == "slsa_ok"

test_mcp_and_model_kinds if {
	d(art({"kind": "mcp_server"})).allow
	d(art({"kind": "model_weight"})).allow
}

test_unknown_kind if d(art({"kind": "browser_extension"})).reason_code == "slsa_unknown_artifact_kind"

test_bad_digest if d(art({"digest": "ABC"})).reason_code == "slsa_artifact_digest_missing"

test_no_clock if {
	r := slsa.decision with input as {"artifact": art({})}
	r.reason_code == "slsa_clock_missing"
}

test_bad_published_at if d(art({"published_at": "last week"})).reason_code == "slsa_published_at_missing"

test_level_2 if d(art({"provenance": object.union(prov, {"slsa_level": 2})})).reason_code == "slsa_provenance_below_l3"

test_level_as_string if d(art({"provenance": object.union(prov, {"slsa_level": "3"})})).reason_code == "slsa_provenance_below_l3"

test_unverified_provenance if d(art({"provenance": object.union(prov, {"verified": "true"})})).reason_code == "slsa_provenance_below_l3"

test_no_provenance if d(object.remove(art({}), ["provenance"])).reason_code == "slsa_provenance_below_l3"

test_subject_mismatch if d(art({"provenance": object.union(prov, {"subject_digest": other})})).reason_code == "slsa_provenance_subject_mismatch"

test_subject_mismatch_not_overridable if dk(art({"provenance": object.union(prov, {"subject_digest": other})}), key).reason_code == "slsa_provenance_subject_mismatch"

test_cooling_period if d(art({"published_at": "2026-12-01T00:00:00Z"})).reason_code == "slsa_cooling_period"

test_future_published_is_cooling if d(art({"published_at": "2027-01-01T00:00:00Z"})).reason_code == "slsa_cooling_period"

test_exactly_30_days_ok if d(art({"published_at": "2026-11-15T00:00:00Z"})).allow

test_exploited_affected if d(art({"vex": [{"cve": "CVE-0000-0001", "status": "affected", "exploited": true}]})).reason_code == "vex_exploited_affected"

test_exploited_flag_missing_is_exploited if d(art({"vex": [{"cve": "CVE-0000-0001", "status": "affected"}]})).reason_code == "vex_exploited_affected"

test_exploited_not_overridable if dk(art({"vex": [{"cve": "CVE-0000-0001", "status": "affected", "exploited": true}]}), key).reason_code == "vex_exploited_affected"

test_affected_not_exploited if d(art({"vex": [{"cve": "CVE-0000-0002", "status": "affected", "exploited": false}]})).reason_code == "vex_affected_not_exploited"

test_under_investigation if d(art({"vex": [{"cve": "CVE-0000-0003", "status": "under_investigation", "exploited": false}]})).reason_code == "vex_affected_not_exploited"

test_not_affected_and_fixed_ok if d(art({"vex": [{"cve": "CVE-0000-0004", "status": "not_affected"}, {"cve": "CVE-0000-0005", "status": "fixed"}]})).allow

test_unknown_vex_status if d(art({"vex": [{"cve": "CVE-0000-0006", "status": "wontfix", "exploited": false}]})).reason_code == "vex_status_unknown"

test_vex_not_a_list if d(art({"vex": "none"})).reason_code == "vex_exploited_affected"

test_vex_entry_not_object if d(art({"vex": ["CVE-0000-0007"]})).reason_code == "vex_exploited_affected"

test_override_waives_cooling if {
	r := dk(art({"published_at": "2026-12-10T00:00:00Z"}), key)
	r.allow
	r.overridden
	r.reason_code == "slsa_override_hardware_key"
}

test_override_waives_missing_l3 if dk(art({"provenance": object.union(prov, {"slsa_level": 1})}), key).overridden

test_override_for_other_digest if dk(art({"published_at": "2026-12-10T00:00:00Z"}), object.union(key, {"artifact_digest": other})).reason_code == "slsa_cooling_period"

test_override_without_uv if dk(art({"published_at": "2026-12-10T00:00:00Z"}), object.union(key, {"user_verified": false})).reason_code == "slsa_cooling_period"

test_override_not_hardware if dk(art({"published_at": "2026-12-10T00:00:00Z"}), object.union(key, {"hardware": false})).reason_code == "slsa_cooling_period"

test_override_unneeded_is_not_recorded if {
	r := dk(art({}), key)
	r.reason_code == "slsa_ok"
	not r.overridden
}

test_kind_not_string if d(art({"kind": ["dependency"]})).reason_code == "slsa_unknown_artifact_kind"

test_override_waives_affected_not_exploited if dk(art({"vex": [{"cve": "CVE-0000-0002", "status": "affected", "exploited": false}]}), key).overridden
