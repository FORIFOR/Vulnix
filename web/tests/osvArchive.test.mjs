import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/osvArchive.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { osvArchiveStream, osvRow } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

/** A minimal ZIP (deflate) with the given files. */
function zip(files) {
  const locals = [], centrals = [];
  let offset = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = Buffer.from(text), data = deflateRawSync(raw), n = Buffer.from(name);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(8, 8);
    local.writeUInt32LE(data.length, 18); local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(n.length, 26);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(8, 10);
    central.writeUInt32LE(data.length, 20); central.writeUInt32LE(raw.length, 24); central.writeUInt16LE(n.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, n, data); centrals.push(central, n);
    offset += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8);
  end.writeUInt16LE(Object.keys(files).length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return new Blob([Buffer.concat([...locals, cd, end])]);
}
const adv = (id, extra = {}) => JSON.stringify({ id, modified: "2026-11-01T00:00:00Z", aliases: ["CVE-2026-1"], details: "long text",
  affected: [{ package: { ecosystem: "PyPI", name: "demo" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.2" }] }], ecosystem_specific: {} }],
  database_specific: { severity: "HIGH", cwe_ids: ["CWE-79"] }, ...extra });

test("a local OSV archive becomes the same NDJSON the server updater emits", async () => {
  const { ecosystem, stream } = await osvArchiveStream(zip({ "GHSA-aaaa-bbbb-cccc.json": adv("GHSA-aaaa-bbbb-cccc"), "PYSEC-2026-1.json": adv("PYSEC-2026-1") }));
  assert.equal(ecosystem, "PyPI");
  const lines = (await new Response(stream).text()).trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.deepEqual(lines.at(-1), { complete: 2, publishedAt: "2026-11-01T00:00:00Z" });
  assert.deepEqual(Object.keys(lines[0]).sort(), ["affected", "aliases", "database_specific", "id", "modified"]);
  assert.deepEqual(lines[0].database_specific, { severity: "HIGH" });            // nothing beyond what is kept
  assert.deepEqual(Object.keys(lines[0].affected[0]).sort(), ["package", "ranges"]);
});

test("anything that is not an OSV archive is refused", async () => {
  await assert.rejects(osvArchiveStream(zip({ "notes.txt": "hello" })));
  await assert.rejects(osvArchiveStream(zip({ "GHSA-x.json": adv("GHSA-other") })).then(async ({ stream }) => new Response(stream).text()));
  assert.throws(() => osvRow({ id: "A" }, "A"));
});
