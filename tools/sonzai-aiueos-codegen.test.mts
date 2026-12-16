import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  computeOntologyCid,
  GENERATED_TARGET_PATHS,
  loadAndValidateSonzaiBundle,
  ONTOLOGY_7735HS_REL_PATH,
  ONTOLOGY_AOSP_COMPAT_REL_PATH,
  parsePureKotobaSource,
  runSonzaiCodegenCli,
  SonzaiCodegenError,
} from "./sonzai-aiueos-codegen.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CODEGEN_PATH = resolve(REPO_ROOT, "tools/sonzai-aiueos-codegen.mts");

function expectCodegenError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => {
      assert.ok(
        err instanceof SonzaiCodegenError,
        `Expected SonzaiCodegenError(${expectedCode}), got ${String(err)}`,
      );
      assert.equal(err.code, expectedCode, `Expected ${expectedCode}, got ${err.code}: ${err.message}`);
      return true;
    },
    `Expected SonzaiCodegenError(${expectedCode})`,
  );
}

function makeIsolatedRepoCopy(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "sonzai-codegen-test-"));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  cpSync(resolve(REPO_ROOT, "ontology"), join(dir, "ontology"), { recursive: true });
  cpSync(resolve(REPO_ROOT, "distributions"), join(dir, "distributions"), { recursive: true });
  cpSync(resolve(REPO_ROOT, "tools/generated"), join(dir, "tools/generated"), { recursive: true });
  cpSync(
    resolve(REPO_ROOT, GENERATED_TARGET_PATHS.architectureMd),
    join(dir, GENERATED_TARGET_PATHS.architectureMd),
  );
  return dir;
}

function replaceOnce(path: string, search: string, replacement: string): void {
  const raw = readFileSync(path, "utf8");
  assert.ok(raw.includes(search), `Expected pattern not found in ${path}: ${search}`);
  writeFileSync(path, raw.replace(search, replacement), "utf8");
}

test("L0 pure S-form parser accepts pure Kotoba forms and refuses EDN tags, reader macros, host interop, and bare nil", () => {
  const valid = `
    ; Pure S-form sample
    (ontology demo.module
      (:version 1)
      (:flags #{:alpha :beta})
      (:meta {:weight 10 :ratio 0.5 :active true :opt nil})
      (:items ["hello\\nworld" -42]))
  `;
  const parsed = parsePureKotobaSource(valid, "valid.kotoba");
  assert.equal(parsed.length, 1);

  const rejectedSamples: Array<[string, string]> = [
    ["EDN #inst tag", '(ontology a (:ts #inst "2026-12-16T00:00:00Z"))'],
    ["EDN #uuid tag", '(ontology a (:id #uuid "550e8400-e29b-41d4-a716-446655440000"))'],
    ["Custom EDN tag", "(ontology a (:v #foo/bar [1]))"],
    ["Reader conditional", "(ontology a #?(:clj 1 :cljs 2))"],
    ["Anonymous fn macro", "(ontology a #(inc %))"],
    ["Discard macro", "(ontology a #_ignored (:version 1))"],
    ["Regex literal", '(ontology a (:re #"^foo$"))'],
    ["Quote macro", "(ontology a 'quoted)"],
    ["Syntax-quote macro", "(ontology a `quoted)"],
    ["Unquote macro", "(ontology a ~unquoted)"],
    ["Deref macro", "(ontology a @atom-ref)"],
    ["Metadata macro", "(ontology a ^:private sym)"],
    ["Char literal backslash", "(ontology a \\newline)"],
    ["Dot method interop", '(ontology a (.exec runtime "sh"))'],
    ["Constructor dot interop", "(ontology a (StringBuilder.))"],
    ["Static class slash interop", "(ontology a (Runtime/getRuntime))"],
    ["Thread interop ..", "(ontology a (.. a b))"],
    ["new operator", "(ontology a (new Object))"],
    ["Bare top-level nil", "nil"],
    ["Unterminated string", '(ontology a "unterminated)'],
    ["Unclosed paren", "(ontology a (:version 1)"],
    ["Odd map literal", "(ontology a {:only-key})"],
  ];

  for (const [label, sample] of rejectedSamples) {
    expectCodegenError(
      () => parsePureKotobaSource(sample, label),
      "ERR_OAC_NON_PURE_FORM_SYNTAX",
    );
  }
});

test("Deterministic :cid/ontology DAG-CBOR CIDv1 is invariant to comments, whitespace, and set/map ordering", () => {
  const formA = parsePureKotobaSource(
    `
    ; First comment
    (ontology test.cid.invariance
      (:version 1)
      (:set-field #{:beta :alpha :gamma})
      (:map-field {:b 2 :a 1}))
    `,
    "formA.kotoba",
  )[0];
  const formB = parsePureKotobaSource(
    `(ontology test.cid.invariance (:version 1) (:set-field #{:gamma :alpha :beta}) (:map-field {:a 1 :b 2})) ; trailing`,
    "formB.kotoba",
  )[0];
  const formModified = parsePureKotobaSource(
    `(ontology test.cid.invariance (:version 2) (:set-field #{:alpha :beta :gamma}) (:map-field {:a 1 :b 2}))`,
    "formModified.kotoba",
  )[0];

  const cidA = computeOntologyCid(formA);
  const cidB = computeOntologyCid(formB);
  const cidMod = computeOntologyCid(formModified);

  assert.match(cidA.cid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(cidA.cidType, ":cid/ontology");
  assert.equal(cidA.cid, cidB.cid);
  assert.equal(cidA.dagCborSha256, cidB.dagCborSha256);
  assert.equal(cidA.dagCborByteLength, cidB.dagCborByteLength);
  assert.notEqual(cidA.cid, cidMod.cid);
});

test("L1 validator rejects unknown declaration heads and Data != Authority action violations", (t) => {
  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      "(projection :proj/sonzai-oac-driven-tests",
      "(defn unauthorized-fn [x] x)\n  (projection :proj/sonzai-oac-driven-tests",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OAC_UNKNOWN_DECLARATION_HEAD");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:capabilities #{:host/verify-manifest})",
      "(:capabilities #{})",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OAC_AUTHORITY_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:authority-source :host-grant-intersection)",
      "(:authority-source :cid-grants-authority)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OAC_AUTHORITY_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:receipt-required true)",
      "(:receipt-required false)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OAC_AUTHORITY_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:modes #{:validate-only :validate-and-execute})",
      "(:modes #{:validate-and-execute})",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OAC_AUTHORITY_VIOLATION");
  }
});

test("L1 domain invariants fail closed on KOTOBA-296 ceiling, Otehon fallback, Linux VM, 4Kn, 36-surface, and Gate violations", (t) => {
  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      "(:physical-score-pct 0)",
      "(:physical-score-pct 25)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      "(:strict-hardware-verified false)",
      "(:strict-hardware-verified true)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      "(:requires-owner-physical-gate true)",
      "(:requires-owner-physical-gate false)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      "(:runtime-fallback-allowed false)",
      "(:runtime-fallback-allowed true)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_OTEHON_RUNTIME_FALLBACK");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      ':vm-kind "awai-vm-android"',
      ':vm-kind "awai-vm-linux"',
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_RETIRED_LINUX_VM_PREMISE");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_7735HS_REL_PATH),
      ":logical-sector-bytes 512",
      ":logical-sector-bytes 4096",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_STORAGE_512E_GPT_INVARIANT");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:category :requiresPhysical7735hsOrThirdPartyReadback)",
      "(:category :implementedInOracleOrQemu)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_SURFACE_CATEGORY_INVARIANT");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      '(:evidence-levels ["design"])',
      '(:evidence-levels ["device"])',
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_GATE_CONTRACT_INVARIANT");
  }

  {
    const dir = makeIsolatedRepoCopy(t);
    replaceOnce(
      join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
      "(:zero-os-flashing true)",
      "(:zero-os-flashing false)",
    );
    expectCodegenError(() => loadAndValidateSonzaiBundle(dir), "ERR_PREFLIGHT_INVENTORY_INVARIANT");
  }
});

test("Subprocess CLI enforces --check zero drift, refuses drift across all 5 targets, propagates SSOT edits, and rejects unknown flags", (t) => {
  // 1. Live repository --check passes exit 0
  const liveOut = JSON.parse(
    execFileSync(process.execPath, [CODEGEN_PATH, "--check"], { encoding: "utf8" }),
  ) as { ok: boolean; mode: string; files: string[] };
  assert.equal(liveOut.ok, true);
  assert.equal(liveOut.mode, "check");
  assert.equal(liveOut.files.length, 5);

  // 2. Isolated repo copy: --write + --check round-trip + drift refusal for all 5 targets
  const dir = makeIsolatedRepoCopy(t);
  const writeRes = runSonzaiCodegenCli(["--write", "--repo-root", dir]);
  assert.equal(writeRes.ok, true);
  assert.equal(runSonzaiCodegenCli(["--check", "--repo-root", dir]).ok, true);

  for (const relPath of Object.values(GENERATED_TARGET_PATHS)) {
    const abs = join(dir, relPath);
    const original = readFileSync(abs, "utf8");
    writeFileSync(abs, `${original}\n// drift-injected\n`, "utf8");

    const driftProc = spawnSync(
      process.execPath,
      [CODEGEN_PATH, "--check", "--repo-root", dir],
      { encoding: "utf8" },
    );
    assert.notEqual(driftProc.status, 0, `Expected non-zero exit on drift in ${relPath}`);
    const parsedErr = JSON.parse(driftProc.stderr.trim()) as {
      ok: boolean;
      errorCode: string;
      driftedFiles: Array<{ path: string; reason: string }>;
    };
    assert.equal(parsedErr.ok, false);
    assert.equal(parsedErr.errorCode, "ERR_GENERATED_ARTIFACT_DRIFT");
    assert.ok(parsedErr.driftedFiles.some((d) => d.path === relPath && d.reason === "content-mismatch"));

    // Restore via --write
    runSonzaiCodegenCli(["--write", "--repo-root", dir]);
    assert.equal(runSonzaiCodegenCli(["--check", "--repo-root", dir]).ok, true);
  }

  // 3. Propagate benign ontology edit across contract, doc, and CID
  const oldCid = writeRes.ontologies.aospCompat.ontologyCid;
  replaceOnce(
    join(dir, ONTOLOGY_AOSP_COMPAT_REL_PATH),
    '(:title "P5 RAM-Live Manifest (55 Scorecard Rows, 36 Surfaces, 12 Blobs, 14 GPT)")',
    '(:title "P5 RAM-Live Manifest (Verified Benign SSOT Edit)")',
  );
  const driftAfterEdit = spawnSync(
    process.execPath,
    [CODEGEN_PATH, "--check", "--repo-root", dir],
    { encoding: "utf8" },
  );
  assert.notEqual(driftAfterEdit.status, 0);

  const regen = runSonzaiCodegenCli(["--write", "--repo-root", dir]);
  assert.notEqual(regen.ontologies.aospCompat.ontologyCid, oldCid);
  assert.ok(
    readFileSync(join(dir, GENERATED_TARGET_PATHS.contractTs), "utf8").includes(
      "P5 RAM-Live Manifest (Verified Benign SSOT Edit)",
    ),
  );
  assert.equal(runSonzaiCodegenCli(["--check", "--repo-root", dir]).ok, true);

  // 4. Unknown CLI flag fails closed
  const badFlag = spawnSync(process.execPath, [CODEGEN_PATH, "--unknown-flag"], { encoding: "utf8" });
  assert.notEqual(badFlag.status, 0);
  const badJson = JSON.parse(badFlag.stderr.trim()) as { errorCode: string };
  assert.equal(badJson.errorCode, "ERR_UNKNOWN_FLAG");
});
