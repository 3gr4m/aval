// SPDX-License-Identifier: AGPL-3.0-only
import { PGlite } from "@electric-sql/pglite"
import type { Db } from "../../src/server/db.js"

export async function memoryDb(): Promise<Db & { pg: PGlite }> {
  const pg = await PGlite.create()
  const wrap = (runner: { query: PGlite["query"] }): Db["query"] => async (sql, params) => {
    const r = await runner.query(sql, (params ?? []) as unknown[])
    return { rows: r.rows as never[], rowCount: r.affectedRows ?? r.rows.length }
  }
  return {
    pg,
    query: wrap(pg),
    tx: (fn) => pg.transaction((t) => fn(wrap(t as unknown as { query: PGlite["query"] }))),
    close: () => pg.close(),
  }
}
