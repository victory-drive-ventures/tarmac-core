# SPDX-License-Identifier: Apache-2.0
# Compiled into the gate-baseline Wasm module. (opa build -t wasm does not embed
# data.json into policy.wasm, so the profile is a rule, not data.)
package tarmac.profile

mode := "baseline"
