// SPDX-License-Identifier: Apache-2.0
/**
 * Node host for the DuckDB blast-radius engine: DuckDB-WASM's blocking
 * bindings, loaded from the locally installed package (never a CDN bundle).
 * Browser hosts build their own SqlRunner over AsyncDuckDB with bundles they
 * serve themselves.
 */

import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import type { SqlRunner } from "./index";

interface BlockingConn {
	query(sql: string): { toArray(): { toJSON(): Record<string, unknown> }[] };
	prepare(sql: string): { query(...params: unknown[]): { toArray(): { toJSON(): Record<string, unknown> }[] }; close(): void };
	close(): void;
}

export interface NodeDuckDb extends SqlRunner {
	readonly version: string;
	close(): void;
}

/** Opens an in-memory DuckDB (WASM, single-threaded, in-process). */
export async function openNodeDuckDb(): Promise<NodeDuckDb> {
	const require = createRequire(import.meta.url);
	const duck = require("@duckdb/duckdb-wasm/blocking") as {
		createDuckDB(bundles: unknown, logger: unknown, runtime: unknown): Promise<{ instantiate(): Promise<unknown>; connect(): BlockingConn }>;
		VoidLogger: new () => unknown;
		NODE_RUNTIME: unknown;
	};
	const dist = dirname(require.resolve("@duckdb/duckdb-wasm/dist/duckdb-mvp.wasm"));
	const db = await duck.createDuckDB(
		{
			mvp: { mainModule: join(dist, "duckdb-mvp.wasm"), mainWorker: join(dist, "duckdb-node-mvp.worker.cjs") },
			eh: { mainModule: join(dist, "duckdb-eh.wasm"), mainWorker: join(dist, "duckdb-node-eh.worker.cjs") },
		},
		new duck.VoidLogger(),
		duck.NODE_RUNTIME,
	);
	await db.instantiate();
	const conn = db.connect();
	const run = (sql: string, params: readonly unknown[] = []) => {
		if (params.length === 0) return conn.query(sql).toArray();
		const stmt = conn.prepare(sql);
		try {
			return stmt.query(...params).toArray();
		} finally {
			stmt.close();
		}
	};
	const version = String(conn.query("SELECT version() AS v").toArray()[0]!.toJSON().v);
	return {
		version,
		exec: (sql, params) => {
			run(sql, params);
		},
		all: (sql, params) => run(sql, params).map((r) => r.toJSON()),
		close: () => conn.close(),
	};
}
