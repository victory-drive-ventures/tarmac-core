# SPDX-License-Identifier: Apache-2.0
package tarmac.primitives.trust_anchors_test

import rego.v1

import data.tarmac.primitives.trust_anchors as ta

d(i) := r if {
	r := ta.decision with input as i
}

leaf := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

root := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

evil := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

fresh := {"checked": true, "fresh": true, "revoked": false}

lo(extra) := object.union({"connection": {"scope": "loopback", "host": "127.0.0.1", "channel": "tls", "leaf_spki_sha256": leaf, "root_spki_sha256": leaf, "root_source": "pinned"}, "pins": [leaf], "crl": fresh}, extra)

ent(extra) := object.union({"connection": {"scope": "enterprise_tls", "host": "idp.example", "channel": "tls", "leaf_spki_sha256": evil, "root_spki_sha256": root, "root_source": "enterprise", "client_cert_presented": true}, "pins": [root], "require_mtls": true, "crl": fresh}, extra)

test_loopback_pinned_ok if d(lo({})).reason_code == "ca_ok"

test_loopback_stdio_ok if d({"connection": {"scope": "loopback", "host": "127.0.0.1", "channel": "stdio"}}).reason_code == "ca_ok"

test_loopback_localhost_name if d(lo({"connection": {"host": "localhost"}})).reason_code == "ca_loopback_host"

test_loopback_plain_http if d(lo({"connection": {"channel": "plain"}})).reason_code == "ca_plaintext"

test_channel_missing if d({"connection": {"scope": "loopback", "host": "127.0.0.1", "leaf_spki_sha256": leaf}, "pins": [leaf], "crl": fresh}).reason_code == "ca_plaintext"

test_stdio_outside_loopback if d(ent({"connection": {"channel": "stdio"}})).reason_code == "ca_stdio_not_loopback"

test_loopback_mitm_root if d(lo({"connection": {"leaf_spki_sha256": evil, "root_spki_sha256": evil, "root_source": "system"}})).reason_code == "ca_unpinned_root"

test_loopback_unpinned_leaf if d(lo({"connection": {"leaf_spki_sha256": evil}})).reason_code == "ca_unpinned_leaf"

test_enterprise_root_pinned if d(ent({})).reason_code == "ca_ok"

test_enterprise_mitm_root if d(ent({"connection": {"root_spki_sha256": evil}})).reason_code == "ca_unpinned_root"

test_enterprise_mtls_missing if d(ent({"connection": {"client_cert_presented": false}})).reason_code == "ca_mtls_missing"

test_mtls_not_required if d(ent({"require_mtls": false, "connection": {"client_cert_presented": false}})).allow

test_bundle_signer_pinned if d({"connection": {"scope": "bundle", "leaf_spki_sha256": leaf}, "pins": [leaf], "crl": fresh}).allow

test_bundle_signer_unpinned if d({"connection": {"scope": "bundle", "leaf_spki_sha256": evil}, "pins": [leaf], "crl": fresh}).reason_code == "ca_unpinned_leaf"

test_crl_missing if d(object.remove(lo({}), ["crl"])).reason_code == "ca_revocation_unchecked"

test_crl_stale if d(lo({"crl": {"fresh": false}})).reason_code == "ca_revocation_unchecked"

test_crl_flag_not_bool if d(lo({"crl": {"checked": "true"}})).reason_code == "ca_revocation_unchecked"

test_revoked if d(lo({"crl": {"revoked": true}})).reason_code == "ca_revoked"

test_visa_ok if d(lo({"grant": {"kind": "visa", "ttl_sec": 120, "crl_checked": true, "crl_fresh": true}})).allow

test_visa_too_long if d(lo({"grant": {"kind": "visa", "ttl_sec": 901, "crl_checked": true, "crl_fresh": true}})).reason_code == "ca_grant_ttl"

test_passport_hour_ok if d(lo({"grant": {"kind": "passport", "ttl_sec": 3600, "crl_checked": true, "crl_fresh": true}})).allow

test_grant_ttl_string if d(lo({"grant": {"kind": "visa", "ttl_sec": "60", "crl_checked": true, "crl_fresh": true}})).reason_code == "ca_grant_ttl"

test_grant_unknown_kind if d(lo({"grant": {"kind": "session", "ttl_sec": 60}})).reason_code == "ca_grant_ttl"

test_grant_crl_unchecked if d(lo({"grant": {"kind": "visa", "ttl_sec": 60, "crl_checked": true}})).reason_code == "ca_grant_revocation_unchecked"

test_pins_not_list if d(lo({"pins": leaf})).reason_code == "ca_unpinned_leaf"

test_uppercase_pin_ignored if d(lo({"pins": [upper(leaf)]})).reason_code == "ca_unpinned_leaf"

test_unknown_scope if d({"connection": {"scope": "anything"}}).reason_code == "ca_unknown_scope"

test_empty if d({}).status == "DENY"

test_scope_not_string if d({"connection": {"scope": ["loopback"], "host": "127.0.0.1", "channel": "stdio"}}).reason_code == "ca_unknown_scope"
