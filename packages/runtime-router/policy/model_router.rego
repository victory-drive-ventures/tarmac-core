# SPDX-License-Identifier: Apache-2.0
# Hardware-adaptive model router policy (Apache-2.0).
#
#   data.tarmac.model_router.route_decision    may this model serve this task
#                                               on this device, at this endpoint?
#   data.tarmac.model_router.checker_decision  may this checker validate a
#                                               patch this author wrote?
#   data.tarmac.model_router.launcher_decision may this local server be started
#                                               (127.0.0.1 only, no remote code)?
#
# Fail-closed: absent or wrongly typed fields deny. Inputs are facts the host
# already computed (tier from the probe, sha256 from the SRI check).
package tarmac.model_router

import rego.v1

tier_rank := {"tier_1_edge": 1, "tier_2_mid": 2, "tier_3_pro": 3, "tier_4_vpc": 4}

tier_cap := {"tier_1_edge": 9, "tier_2_mid": 35, "tier_3_pro": 72, "tier_4_vpc": 1000}

decision(allow, code, reason) := {"allow": allow, "reason_code": code, "reason": reason}

model := object.get(input, "model", {})

device_tier := object.get(input, ["device", "tier"], "")

model_tier := object.get(model, "tier", "")

endpoint := object.get(input, "endpoint", {})

# ------------------------------------------------------------------ endpoint

blocked_host(h) if h == "169.254.169.254"

blocked_host(h) if h == "localhost"

blocked_host(h) if endswith(h, ".local")

blocked_host(h) if endswith(h, ".internal")

loopback_ok if {
	endpoint.kind == "loopback"
	endpoint.host == "127.0.0.1"
	is_number(endpoint.port)
	endpoint.port in object.get(input, "allowed_ports", [])
}

webgpu_ok if endpoint.kind == "webgpu"

vpc_ok if {
	endpoint.kind == "vpc"
	device_tier == "tier_4_vpc"
	is_string(endpoint.host)
	not blocked_host(endpoint.host)
	endpoint.host in object.get(input, "vpc_allowlist", [])
}

endpoint_ok if loopback_ok

endpoint_ok if webgpu_ok

endpoint_ok if vpc_ok

# ------------------------------------------------------------------ params

params_ok if {
	is_number(model.active_params_b)
	model.active_params_b <= tier_cap[device_tier]
}

params_ok if {
	device_tier == "tier_4_vpc"
	model.active_params_b == null
}

pinned if regex.match(`^[0-9a-f]{64}$`, object.get(model, "sha256", ""))

sri_ok if {
	pinned
	object.get(input, ["sri", "verified"], false) == true
	input.sri.sha256 == model.sha256
}

route_decision := decision(false, "router_device_unknown", "No probed device tier.") if {
	not tier_rank[device_tier]
} else := decision(false, "router_model_unknown", "Model has no tier or family.") if {
	not tier_rank[model_tier]
} else := decision(false, "router_tier_exceeded", "Model's tier is above the device's tier.") if {
	tier_rank[model_tier] > tier_rank[device_tier]
} else := decision(false, "router_param_cap", "Model's active parameters exceed the device tier's cap.") if {
	not params_ok
} else := decision(false, "router_endpoint_refused", "Endpoint is not 127.0.0.1 on an allowed port, in-browser WebGPU, or an allow-listed VPC host.") if {
	not endpoint_ok
} else := decision(false, "router_unpinned", "Model weights are not pinned to a SHA-256.") if {
	not pinned
} else := decision(false, "router_sri_failed", "Weights did not verify against the pinned SHA-256.") if {
	not sri_ok
} else := decision(false, "router_license_unapproved", "Model license is not recorded or not on the approved list.") if {
	not license_ok
} else := decision(true, "router_ok", "Model admitted on this device.")

# Weights are admitted only under a license the operator recorded and approved
# (default list: Apache-2.0, MIT). A missing license is not approval.
default_licenses := ["Apache-2.0", "MIT"]

license_ok if {
	l := object.get(model, "license", null)
	is_string(l)
	l in object.get(input, "license_allowlist", default_licenses)
}

# ------------------------------------------------------------------ checker separation

family(m) := lower(object.get(m, "family", ""))

checker_decision := decision(false, "checker_family_missing", "Author and checker must both name a model family.") if {
	not is_string(object.get(object.get(input, "author", {}), "family", null))
} else := decision(false, "checker_family_missing", "Author and checker must both name a model family.") if {
	not is_string(object.get(object.get(input, "checker", {}), "family", null))
} else := decision(false, "checker_family_missing", "Author and checker must both name a model family.") if {
	family(input.author) == ""
} else := decision(false, "checker_same_family", "A model family may not validate its own patch.") if {
	family(input.author) == family(input.checker)
} else := decision(true, "checker_separated", "Checker is from a different model family.")

# ------------------------------------------------------------------ launcher

launch := object.get(input, "launch", {})

launch_args := a if {
	a := object.get(launch, "args", [])
	is_array(a)
} else := []

launch_env := e if {
	e := object.get(launch, "env", {})
	is_object(e)
} else := {}

host_flags := {"--host", "--bind", "--listen"}

flag_name(a) := split(a, "=")[0]

# A host flag whose value (inline or next arg) is not exactly 127.0.0.1.
bad_bind if {
	some i, a in launch_args
	flag_name(a) in host_flags
	not contains(a, "=")
	next_arg(i) != "127.0.0.1"
}

next_arg(i) := launch_args[i + 1] if {
	i + 1 < count(launch_args)
} else := ""

bad_bind if {
	some a in launch_args
	contains(a, "=")
	flag_name(a) in host_flags
	substring(a, count(flag_name(a)) + 1, -1) != "127.0.0.1"
}

bad_bind if {
	h := object.get(launch_env, "OLLAMA_HOST", null)
	h != null
	h != sprintf("127.0.0.1:%v", [launch.port])
}

has_bind if {
	some a in launch_args
	flag_name(a) in host_flags
}

has_bind if object.get(launch_env, "OLLAMA_HOST", null) != null

remote_code if {
	some a in launch_args
	regex.match(`(?i)trust[-_]remote[-_]code`, a)
}

remote_code if object.get(launch, "trust_remote_code", true) != false

remote_code if {
	some k, v in launch_env
	regex.match(`(?i)trust[-_]remote[-_]code`, k)
	not lower(sprintf("%v", [v])) in {"0", "false"}
}

launcher_decision := decision(false, "launch_unknown", "Unknown launcher.") if {
	not object.get(launch, "launcher", "") in {"llama.cpp", "ollama", "vllm"}
} else := decision(false, "launch_remote_code", "Remote code execution (trust_remote_code) is refused.") if {
	remote_code
} else := decision(false, "launch_host_not_loopback", "Server must bind exactly 127.0.0.1.") if {
	bad_bind
} else := decision(false, "launch_host_not_loopback", "Server must bind 127.0.0.1 explicitly (defaults vary by version).") if {
	not has_bind
} else := decision(false, "launch_port_not_allowed", "Port is not on the loopback allow-list.") if {
	not launch.port in object.get(input, "allowed_ports", [])
} else := decision(true, "launch_ok", "Loopback-only launch, no remote code.")
