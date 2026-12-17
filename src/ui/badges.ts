// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic control-plane badges, framework-free.
 *
 * Every UI that shows primitive state renders these exact labels, so a
 * screenshot from one app reads the same as another and a test can assert
 * on the text. Pair with @airlock/tarmac/ui/control-plane.css:
 *   <span class="cp-badge" data-tone={b.tone}>{b.label}</span>
 *
 * Core owns the Reef / Jetway / Visa cells. A layer built on top may append
 * its own status cells through `extensions`; core never names them.
 */

export type BadgeTone = "ok" | "warn" | "deny" | "info" | "neutral";

export interface Badge {
	readonly key: string;
	readonly label: string;
	readonly tone: BadgeTone;
}

export interface PrimitiveState {
	/** Signing algorithm of the receipt/Visa keys; always ES256 on P-256 here. */
	readonly signing?: "ECDSA-P256" | null;
	readonly taint?: "CLEAN" | "EXTERNAL" | null;
	readonly visa?: "ACTIVE" | "EXPIRED" | "NONE" | null;
	readonly dpop?: "BOUND" | "UNBOUND" | null;
	readonly jetway?: "ADMITTED" | "DENIED" | "IDLE" | null;
	/** Passkey counter-signature for the current high-risk action. */
	readonly stepUp?: "SIGNED" | "REQUIRED" | null;
	/** Last Windtunnel replay of a candidate policy. */
	readonly windtunnel?: "DETERMINISTIC" | "DIVERGED" | null;
	/** Set when running as an IS_PUBLIC_DEMO sandbox. */
	readonly demo?: boolean;
}

/** Generic status vocabulary an extension cell may report. */
export type ExtensionValue = "SYNCED" | "STALE" | "OFFLINE" | "VERIFIED" | "FAILED" | "PENDING" | "REVOKED" | "EXPIRED";

/** A status cell contributed by a layer above core, appended after core's own. */
export interface StripExtension {
	/** Stable id; also the badge key and the `primitive-<id>` test id. */
	readonly id: string;
	/** Cell label, e.g. "Registry". */
	readonly label: string;
	/** Badge prefix; defaults to the upper-cased label. */
	readonly badge?: string;
	/** Current value; null shows the cell with `fallback` and no badge. */
	readonly value: ExtensionValue | null;
	/** Shown (lower-cased) when there is no detail and no value. */
	readonly fallback?: ExtensionValue;
	readonly detail?: string;
}

const TONES: Readonly<Record<string, BadgeTone>> = {
	"ECDSA-P256": "info",
	CLEAN: "ok",
	EXTERNAL: "warn",
	ACTIVE: "ok",
	EXPIRED: "deny",
	NONE: "neutral",
	BOUND: "ok",
	UNBOUND: "deny",
	ADMITTED: "ok",
	DENIED: "deny",
	IDLE: "neutral",
	SYNCED: "ok",
	STALE: "warn",
	OFFLINE: "neutral",
	VERIFIED: "ok",
	FAILED: "deny",
	PENDING: "neutral",
	REVOKED: "deny",
	SIGNED: "ok",
	REQUIRED: "warn",
	DETERMINISTIC: "ok",
	DIVERGED: "warn",
	DEMO: "info",
};

/** Tone for any value in the shared vocabulary; unknown or empty is neutral. */
export function statusTone(value: string | null | undefined): BadgeTone {
	return value ? (TONES[value] ?? "neutral") : "neutral";
}

/** Badges for every field that is set, in a fixed order, then each extension that has a value. */
export function primitiveBadges(state: PrimitiveState, extensions: readonly StripExtension[] = []): readonly Badge[] {
	const out: Badge[] = [];
	const add = (key: string, prefix: string | null, value: string | null | undefined) => {
		if (!value) return;
		out.push({ key, label: prefix ? `${prefix}: ${value}` : value, tone: statusTone(value) });
	};
	add("signing", null, state.signing);
	add("taint", "TAINT", state.taint);
	add("visa", "VISA", state.visa);
	add("dpop", "DPOP", state.dpop);
	add("jetway", "JETWAY", state.jetway);
	add("stepUp", "STEP-UP", state.stepUp);
	add("windtunnel", "WINDTUNNEL", state.windtunnel);
	if (state.demo) add("demo", null, "DEMO");
	for (const e of extensions) add(e.id, e.badge ?? e.label.toUpperCase(), e.value);
	return out;
}

/** Core's own strip cells. */
export type CorePrimitiveId = "reef" | "jetway" | "visa";

/** One status strip cell: core's Reef / Jetway / Visa, then any extensions. */
export interface PrimitiveCell {
	readonly id: string;
	readonly label: string;
	readonly tone: BadgeTone;
	readonly detail: string;
}

export function primitiveStrip(
	state: PrimitiveState & { readonly detail?: Partial<Record<CorePrimitiveId, string>> },
	extensions: readonly StripExtension[] = [],
): readonly PrimitiveCell[] {
	const d = state.detail ?? {};
	return [
		{ id: "reef", label: "Reef", tone: statusTone(state.taint), detail: d.reef ?? (state.taint ? `taint ${state.taint.toLowerCase()}` : "no stamp") },
		{ id: "jetway", label: "Jetway", tone: statusTone(state.jetway), detail: d.jetway ?? (state.jetway ?? "IDLE").toLowerCase() },
		{
			id: "visa",
			label: "Visa",
			tone: state.visa === "ACTIVE" && state.dpop !== "BOUND" ? "warn" : statusTone(state.visa),
			detail: d.visa ?? `${(state.visa ?? "NONE").toLowerCase()} · dpop ${(state.dpop ?? "UNBOUND").toLowerCase()}`,
		},
		...extensions.map((e) => ({
			id: e.id,
			label: e.label,
			tone: statusTone(e.value),
			detail: e.detail ?? (e.value ?? e.fallback ?? "PENDING").toLowerCase(),
		})),
	];
}
