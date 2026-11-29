/** Comparison of two source-folder scans: what is no longer found, what is new, what remains.
 *
 * Findings are matched by category, rule title and file (not by line: an edit above a
 * finding moves it). Only "対策が必要" findings are compared. "No longer found" means these
 * rules no longer match; it does not prove the weakness is gone.
 */
export type DiffRow = { category: string; title: string; status: string; location?: { path: string } };
export type ScanDiff = { before: number; after: number; gone: DiffRow[]; added: DiffRow[]; kept: DiffRow[] };

const key = (row: DiffRow) => `${row.category}\u0000${row.title}\u0000${row.location?.path ?? ""}`;

export function scanDiff(previous: DiffRow[], current: DiffRow[]): ScanDiff {
  const before = previous.filter((row) => row.status === "action");
  const after = current.filter((row) => row.status === "action");
  const left = new Map<string, DiffRow[]>();
  for (const row of before) left.set(key(row), [...(left.get(key(row)) ?? []), row]);
  const added: DiffRow[] = [];
  const kept: DiffRow[] = [];
  for (const row of after) {
    const pool = left.get(key(row));
    if (pool?.length) { pool.pop(); kept.push(row); } else added.push(row);
  }
  const gone = [...left.values()].flat();
  return { before: before.length, after: after.length, gone, added, kept };
}
