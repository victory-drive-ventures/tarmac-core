# SPDX-License-Identifier: Apache-2.0
package tarmac.model_router_test

import rego.v1

import data.tarmac.model_router

pin := concat("", ["ab" | some _ in numbers.range(1, 32)])

base := {
	"device": {"tier": "tier_1_edge"},
	"model": {"id": "gemma-4-e4b-it", "family": "gemma-4", "tier": "tier_1_edge", "active_params_b": 4, "sha256": pin, "license": "Apache-2.0"},
	"endpoint": {"kind": "loopback", "host": "127.0.0.1", "port": 8080},
	"allowed_ports": [8080],
	"sri": {"verified": true, "sha256": pin},
}

test_route_ok if model_router.route_decision.allow with input as base

test_route_tier_exceeded if {
	d := model_router.route_decision with input as object.union(base, {"model": object.union(base.model, {"tier": "tier_3_pro", "active_params_b": 70})})
	d.reason_code == "router_tier_exceeded"
}

test_route_param_cap if {
	d := model_router.route_decision with input as object.union(base, {"model": object.union(base.model, {"active_params_b": 12})})
	d.reason_code == "router_param_cap"
}

test_route_refuses_non_loopback_hosts if {
	every h in ["localhost", "169.254.169.254", "gpu.internal", "box.local", "10.0.0.5", "api.example.com"] {
		d := model_router.route_decision with input as object.union(base, {"endpoint": {"kind": "loopback", "host": h, "port": 8080}})
		d.reason_code == "router_endpoint_refused"
	}
}

test_route_refuses_unlisted_port if {
	d := model_router.route_decision with input as object.union(base, {"endpoint": {"kind": "loopback", "host": "127.0.0.1", "port": 9999}})
	d.reason_code == "router_endpoint_refused"
}

test_route_vpc_only_on_tier4_allowlist if {
	vpc := object.union(base, {"endpoint": {"kind": "vpc", "host": "llm.corp.example", "port": 443}, "vpc_allowlist": ["llm.corp.example"]})
	not model_router.route_decision.allow with input as vpc
	model_router.route_decision.allow with input as object.union(vpc, {"device": {"tier": "tier_4_vpc"}})
	not model_router.route_decision.allow with input as object.union(vpc, {"device": {"tier": "tier_4_vpc"}, "vpc_allowlist": []})
}

test_route_unpinned_and_sri if {
	d1 := model_router.route_decision with input as object.union(base, {"model": object.union(base.model, {"sha256": null})})
	d1.reason_code == "router_unpinned"
	d2 := model_router.route_decision with input as object.union(base, {"sri": {"verified": true, "sha256": "00"}})
	d2.reason_code == "router_sri_failed"
	d3 := model_router.route_decision with input as object.union(base, {"sri": {"verified": "true", "sha256": pin}})
	d3.reason_code == "router_sri_failed"
}

test_route_wrong_types_deny if {
	every inp in [{}, {"device": {"tier": 1}}, object.union(base, {"model": object.union(base.model, {"active_params_b": "4"})}), object.union(base, {"endpoint": {"kind": "loopback", "host": "127.0.0.1", "port": "8080"}}), object.union(base, {"allowed_ports": null})] {
		not model_router.route_decision.allow with input as inp
	}
}

test_checker_separated if model_router.checker_decision.allow with input as {"author": {"family": "gemma-4"}, "checker": {"family": "granite-4.2"}}

test_checker_same_family_refused if {
	every pair in [["gemma-4", "gemma-4"], ["Qwen-4", "qwen-4"], ["granite-4.2", "GRANITE-4.2"]] {
		d := model_router.checker_decision with input as {"author": {"family": pair[0]}, "checker": {"family": pair[1]}}
		d.reason_code == "checker_same_family"
	}
}

test_checker_missing_family_refused if {
	every inp in [{}, {"author": {"family": "gemma-4"}}, {"author": {"family": ""}, "checker": {"family": ""}}, {"author": {"family": 3}, "checker": {"family": "qwen-4"}}] {
		not model_router.checker_decision.allow with input as inp
	}
}

test_route_license_missing if {
	d := model_router.route_decision with input as object.union(object.remove(base, ["model"]), {"model": object.remove(base.model, ["license"])})
	d.reason_code == "router_license_unapproved"
}

test_route_license_not_approved if {
	d := model_router.route_decision with input as object.union(base, {"model": object.union(base.model, {"license": "LicenseRef-Llama-3.3-Community"})})
	d.reason_code == "router_license_unapproved"
}

test_route_license_operator_allowlist if {
	model_router.route_decision.allow with input as object.union(base, {"model": object.union(base.model, {"license": "LicenseRef-Llama-3.3-Community"}), "license_allowlist": ["LicenseRef-Llama-3.3-Community"]})
}

launch_ok := {"allowed_ports": [8080, 11434], "launch": {"launcher": "llama.cpp", "port": 8080, "trust_remote_code": false, "args": ["--host", "127.0.0.1", "--port", "8080", "--n-gpu-layers", "all"], "env": {}}}

ld(patch) := r if {
	r := model_router.launcher_decision with input as object.union(launch_ok, {"launch": object.union(launch_ok.launch, patch)})
}

test_launch_ok if ld({}).reason_code == "launch_ok"

test_launch_ollama_env_ok if ld({"launcher": "ollama", "port": 11434, "args": ["serve"], "env": {"OLLAMA_HOST": "127.0.0.1:11434"}}).reason_code == "launch_ok"

test_launch_refuses_wildcard_binds if {
	every h in ["0.0.0.0", "::", "127.0.0.1,0.0.0.0", "localhost", "192.168.1.5"] {
		ld({"args": ["--host", h, "--port", "8080"]}).reason_code == "launch_host_not_loopback"
	}
}

test_launch_refuses_inline_bind if ld({"args": ["--host=0.0.0.0"]}).reason_code == "launch_host_not_loopback"

test_launch_refuses_missing_bind if ld({"args": ["--port", "8080"]}).reason_code == "launch_host_not_loopback"

test_launch_refuses_dangling_host_flag if ld({"args": ["--port", "8080", "--host"]}).reason_code == "launch_host_not_loopback"

test_launch_refuses_ollama_wildcard if ld({"launcher": "ollama", "port": 11434, "args": ["serve"], "env": {"OLLAMA_HOST": "0.0.0.0:11434"}}).reason_code == "launch_host_not_loopback"

test_launch_refuses_remote_code_flag if ld({"launcher": "vllm", "args": ["serve", "m", "--host", "127.0.0.1", "--trust-remote-code"]}).reason_code == "launch_remote_code"

test_launch_refuses_remote_code_env if ld({"env": {"TRUST_REMOTE_CODE": "1"}}).reason_code == "launch_remote_code"

test_launch_refuses_missing_trust_field if {
	r := model_router.launcher_decision with input as {"allowed_ports": launch_ok.allowed_ports, "launch": object.remove(launch_ok.launch, ["trust_remote_code"])}
	r.reason_code == "launch_remote_code"
}

test_launch_refuses_port if ld({"port": 9999}).reason_code == "launch_port_not_allowed"

test_launch_unknown if ld({"launcher": "textgen"}).reason_code == "launch_unknown"

test_launch_empty_input_denied if {
	r := model_router.launcher_decision with input as {}
	r.allow == false
}
