import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/ownershipMethods.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { methodSupported, recommendedOwnershipMethod } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const env = (o) => ({ googleOwnership: false, fileProof: true, dnsTxtAvailable: true, ...o });

test("DNS TXT cannot be chosen where the server has no resolver", () => {
  assert.equal(methodSupported("dns_txt", env({ dnsTxtAvailable: false })), false);
  assert.equal(methodSupported("dns_txt", env({})), true);
});

test("DNS TXT is never suggested where it cannot be checked", () => {
  assert.equal(recommendedOwnershipMethod(env({ fileProof: false, dnsTxtAvailable: false })), null);
  assert.equal(recommendedOwnershipMethod(env({ fileProof: false })), "dns_txt");
  assert.equal(recommendedOwnershipMethod(env({ dnsTxtAvailable: false })), "well_known");
  assert.equal(recommendedOwnershipMethod(env({ googleOwnership: true })), "google_search_console");
});
