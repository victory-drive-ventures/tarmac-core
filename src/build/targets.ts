// SPDX-License-Identifier: Apache-2.0
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { RegoTarget } from "./compile.ts";

/** This package's own policies/ directory. */
export const CORE_POLICIES_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "policies");

/** The core gate compiled once per profile: `gate-baseline` and `gate-strict`. */
export function coreGateTargets(policiesDir = CORE_POLICIES_DIR): RegoTarget[] {
	return (["baseline", "strict"] as const).map((profile) => ({
		name: `gate-${profile}`,
		entrypoint: "tarmac/gate/decision",
		roots: [join(policiesDir, "gate"), join(policiesDir, "profiles", profile)],
	}));
}
