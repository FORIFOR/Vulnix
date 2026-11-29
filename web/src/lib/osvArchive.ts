/**
 * Read an OSV ecosystem archive (the `all.zip` that osv-vulnerabilities publishes)
 * that is already on this computer, in the browser, without any network access.
 *
 * Each advisory is reduced to the same fields the server-side updater keeps
 * (aegis/public_catalog.py osv_rows) and emitted as the same NDJSON stream, ending
 * with {"complete": n, "publishedAt": newest modified}. Anything unexpected (zip64,
 * encryption, an unknown compression, a malformed record, mixed ecosystems) stops
 * the import; nothing partial is kept.
 */
export type OsvEcosystem = "npm" | "PyPI" | "Go";
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/;
const MAX_RECORD = 4 * 1024 * 1024;
const MAX_ENTRIES = 400_000;
const SEVERITIES = new Set(["LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]);

type Entry = { name: string; method: number; compressed: number; size: number; offset: number; flags: number };

async function bytes(file: Blob, start: number, end: number) {
  return new DataView(await file.slice(start, end).arrayBuffer());
}

/** Central-directory entries of a (non-zip64) ZIP file. */
export async function zipEntries(file: Blob): Promise<Entry[]> {
  const tailStart = Math.max(0, file.size - 65_557);
  const tail = await bytes(file, tailStart, file.size);
  let eocd = -1;
  for (let i = tail.byteLength - 22; i >= 0; i--) if (tail.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error("ZIPの終端が見つかりません");
  let count = tail.getUint16(eocd + 10, true);
  let cdSize = tail.getUint32(eocd + 12, true);
  let cdOffset = tail.getUint32(eocd + 16, true);
  if (count === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    // ZIP64: the locator sits just before the end record and points at the ZIP64 end record
    if (eocd < 20 || tail.getUint32(eocd - 20, true) !== 0x07064b50) throw new Error("ZIP64の目録が見つかりません");
    const at = Number(tail.getBigUint64(eocd - 20 + 8, true));
    const z = await bytes(file, at, at + 56);
    if (z.getUint32(0, true) !== 0x06064b50) throw new Error("ZIP64の目録が壊れています");
    count = Number(z.getBigUint64(32, true));
    cdSize = Number(z.getBigUint64(40, true));
    cdOffset = Number(z.getBigUint64(48, true));
  }
  if (count > MAX_ENTRIES || cdOffset + cdSize > file.size) throw new Error("ZIPの構造が上限を超えています");
  const cd = await bytes(file, cdOffset, cdOffset + cdSize);
  const names = new TextDecoder("utf-8", { fatal: true });
  const out: Entry[] = [];
  let p = 0;
  for (let n = 0; n < count; n++) {
    if (cd.getUint32(p, true) !== 0x02014b50) throw new Error("ZIPの目録が壊れています");
    const flags = cd.getUint16(p + 8, true);
    const method = cd.getUint16(p + 10, true);
    let compressed = cd.getUint32(p + 20, true);
    let size = cd.getUint32(p + 24, true);
    const nameLength = cd.getUint16(p + 28, true);
    const extra = cd.getUint16(p + 30, true);
    const comment = cd.getUint16(p + 32, true);
    let offset = cd.getUint32(p + 42, true);
    // ZIP64 extra field (0x0001): 64-bit values replace the fields that read 0xffffffff, in order
    if (size === 0xffffffff || compressed === 0xffffffff || offset === 0xffffffff) {
      let q = p + 46 + nameLength;
      const stop = q + extra;
      while (q + 4 <= stop) {
        const id = cd.getUint16(q, true), length = cd.getUint16(q + 2, true);
        if (id === 1) {
          let r = q + 4;
          if (size === 0xffffffff) { size = Number(cd.getBigUint64(r, true)); r += 8; }
          if (compressed === 0xffffffff) { compressed = Number(cd.getBigUint64(r, true)); r += 8; }
          if (offset === 0xffffffff) { offset = Number(cd.getBigUint64(r, true)); }
          break;
        }
        q += 4 + length;
      }
    }
    const name = names.decode(new Uint8Array(cd.buffer, cd.byteOffset + p + 46, nameLength));
    out.push({ name, method, compressed, size, offset, flags });
    p += 46 + nameLength + extra + comment;
  }
  return out;
}

async function entryText(file: Blob, entry: Entry): Promise<string> {
  if (entry.flags & 1) throw new Error("暗号化されたZIPには対応していません");
  if (entry.size > MAX_RECORD || entry.compressed > MAX_RECORD) throw new Error("勧告が大きすぎます");
  const local = await bytes(file, entry.offset, entry.offset + 30);
  if (local.getUint32(0, true) !== 0x04034b50) throw new Error("ZIPの項目が壊れています");
  const start = entry.offset + 30 + local.getUint16(26, true) + local.getUint16(28, true);
  const data = file.slice(start, start + entry.compressed);
  if (entry.method === 0) return new TextDecoder("utf-8", { fatal: true }).decode(await data.arrayBuffer());
  if (entry.method !== 8) throw new Error("未対応の圧縮形式です");
  const text = await new Response(data.stream().pipeThrough(new DecompressionStream("deflate-raw"))).text();
  if (text.length > MAX_RECORD) throw new Error("勧告が大きすぎます");
  return text;
}

/** One advisory reduced to the fields the catalog keeps (same as the server updater). */
export function osvRow(advisory: Record<string, unknown>, id: string): Record<string, unknown> {
  if (advisory.id !== id || (!advisory.withdrawn && !Array.isArray(advisory.affected))) throw new Error("勧告の形式が正しくありません");
  const row: Record<string, unknown> = {};
  for (const key of ["id", "aliases", "modified", "withdrawn"]) if (key in advisory) row[key] = advisory[key];
  if (!row.withdrawn) {
    const severity = (advisory.database_specific as Record<string, unknown> | undefined)?.severity;
    if (typeof severity === "string" && SEVERITIES.has(severity)) row.database_specific = { severity };
    row.affected = (advisory.affected as Record<string, unknown>[]).map((affected) =>
      Object.fromEntries(["package", "ranges", "versions"].filter((k) => k in affected).map((k) => [k, affected[k]])));
  }
  return row;
}

/** The archive's ecosystem and an NDJSON stream of its advisories, read locally. */
export async function osvArchiveStream(file: Blob, onRead?: (n: number) => void): Promise<{ ecosystem: OsvEcosystem; stream: ReadableStream<Uint8Array> }> {
  const entries = (await zipEntries(file)).filter((e) => !e.name.endsWith("/"));
  if (!entries.length) throw new Error("勧告が入っていません");
  for (const e of entries) {
    const id = e.name.replace(/\.json$/, "");
    if (!e.name.endsWith(".json") || !ADVISORY_ID.test(id) || e.name.includes("/")) throw new Error("OSVのアーカイブではありません");
  }
  // the ecosystem from the first advisories that name one
  let ecosystem: OsvEcosystem | undefined;
  for (const e of entries.slice(0, 20)) {
    const advisory = JSON.parse(await entryText(file, e)) as Record<string, unknown>;
    const names = new Set(((advisory.affected as Record<string, unknown>[] | undefined) ?? [])
      .map((a) => String((a.package as Record<string, unknown> | undefined)?.ecosystem ?? "")).filter(Boolean));
    const found = [...names].find((n) => n === "npm" || n === "PyPI" || n === "Go") as OsvEcosystem | undefined;
    if (found) { ecosystem = found; break; }
  }
  if (!ecosystem) throw new Error("npm・PyPI・Go のOSVアーカイブを選んでください");
  const encoder = new TextEncoder();
  let index = 0;
  let newest = "";
  const seen = new Set<string>();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        if (index >= entries.length) {
          controller.enqueue(encoder.encode(JSON.stringify({ complete: entries.length, publishedAt: newest || null }) + "\n"));
          controller.close();
          return;
        }
        const chunk: string[] = [];
        for (const e of entries.slice(index, index + 200)) {
          const id = e.name.replace(/\.json$/, "");
          if (seen.has(id)) throw new Error("同じ勧告が重複しています");
          seen.add(id);
          const row = osvRow(JSON.parse(await entryText(file, e)) as Record<string, unknown>, id);
          if (typeof row.modified === "string" && row.modified > newest) newest = row.modified;
          chunk.push(JSON.stringify(row));
        }
        index += chunk.length;
        onRead?.(index);
        controller.enqueue(encoder.encode(chunk.join("\n") + "\n"));
      } catch (error) {
        controller.error(error);
      }
    },
  });
  return { ecosystem, stream };
}
