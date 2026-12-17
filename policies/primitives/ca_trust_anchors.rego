# SPDX-License-Identifier: Apache-2.0
# Certificate and trust-anchor pinning. Entrypoint
# tarmac/primitives/trust_anchors/decision. TS mirror: decideTrustAnchor in
# src/primitives/trust-anchors.ts (Wasm-pinned in test/trust-anchors.test.ts).
#
# Scopes:
#   loopback        a 127.0.0.1 service. stdio needs no TLS; otherwise TLS with
#                   the leaf SPKI pinned (self-signed is fine: the pin is the trust).
#   bundle          a signed policy bundle; the signer's SPKI must be pinned.
#   enterprise_tls  an enterprise TLS / mTLS boundary; the chain's root SPKI must
#                   be pinned and, for mTLS, a client certificate presented.
#
# A chain that ends in a root the OS, an enterprise or a user trust store
# supplies is refused unless that root's SPKI is itself pinned: an interception
# (MITM) root installed on the machine never becomes trusted by being installed.
# Every scope needs a fresh CRL-Lite check of the pinned key, and a Passport or
# Visa riding the connection must be short-lived and CRL-checked too.
#
# Input (hex SHA-256 of DER SubjectPublicKeyInfo throughout):
#   connection.scope, connection.host, connection.channel ("stdio" | "tls" | "plain"),
#   connection.leaf_spki_sha256, connection.root_spki_sha256,
#   connection.root_source ("pinned" | "system" | "enterprise" | "user"),
#   connection.client_cert_presented (bool, enterprise mTLS)
#   pins                    array of pinned SPKI hashes for this service
#   require_mtls            bool
#   crl.checked, crl.fresh, crl.revoked     bool, for the pinned key
#   grant.kind ("passport" | "visa"), grant.ttl_sec, grant.crl_checked, grant.crl_fresh   optional
package tarmac.primitives.trust_anchors

import rego.v1

scopes := {"loopback", "bundle", "enterprise_tls"}

max_ttl := {"visa": 900, "passport": 3600}

str(path) := v if {
	v := object.get(input, path, "")
	is_string(v)
} else := ""

flag(path) if object.get(input, path, false) == true

pins := {p | some p in object.get(input, "pins", []); is_string(p); regex.match(`^[0-9a-f]{64}$`, p)} if {
	is_array(object.get(input, "pins", null))
} else := set()

scope := str(["connection", "scope"])

channel := str(["connection", "channel"])

leaf_pinned if str(["connection", "leaf_spki_sha256"]) in pins

root_pinned if str(["connection", "root_spki_sha256"]) in pins

grant_present if object.get(input, "grant", null) != null

grant_kind := str(["grant", "kind"])

grant_ttl := t if {
	t := object.get(input, ["grant", "ttl_sec"], null)
	is_number(t)
} else := -1

grant_ok if {
	grant_kind in object.keys(max_ttl)
	grant_ttl > 0
	grant_ttl <= max_ttl[grant_kind]
}

result(allow, code) := {"allow": allow, "status": status(allow), "reason_code": code}

status(true) := "ALLOW"

status(false) := "DENY"

decision := result(false, "ca_unknown_scope") if {
	not scope in scopes
} else := result(false, "ca_loopback_host") if {
	scope == "loopback"
	str(["connection", "host"]) != "127.0.0.1"
} else := result(false, "ca_plaintext") if {
	scope != "bundle"
	not channel in {"tls", "stdio"}
} else := result(false, "ca_stdio_not_loopback") if {
	channel == "stdio"
	scope != "loopback"
} else := result(false, "ca_unpinned_root") if {
	scope == "enterprise_tls"
	not root_pinned
} else := result(false, "ca_unpinned_root") if {
	scope == "loopback"
	channel == "tls"
	str(["connection", "root_source"]) != "pinned"
	not root_pinned
} else := result(false, "ca_unpinned_leaf") if {
	scope in {"loopback", "bundle"}
	channel != "stdio"
	not leaf_pinned
} else := result(false, "ca_mtls_missing") if {
	scope == "enterprise_tls"
	flag(["require_mtls"])
	not flag(["connection", "client_cert_presented"])
} else := result(false, "ca_revocation_unchecked") if {
	channel != "stdio"
	not crl_ok
} else := result(false, "ca_revoked") if {
	flag(["crl", "revoked"])
} else := result(false, "ca_grant_ttl") if {
	grant_present
	not grant_ok
} else := result(false, "ca_grant_revocation_unchecked") if {
	grant_present
	not grant_crl_ok
} else := result(true, "ca_ok")

crl_ok if {
	flag(["crl", "checked"])
	flag(["crl", "fresh"])
}

grant_crl_ok if {
	flag(["grant", "crl_checked"])
	flag(["grant", "crl_fresh"])
}
