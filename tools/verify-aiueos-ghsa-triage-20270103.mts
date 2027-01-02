// AIUEOS GHSA Triage & Security Alerts Refresh Verifier (2027-01-03)
// Scope: codex:KOTOBA-1045 (item:2044).
//
// Seals and fail-closed verifies a v2 DAG-CBOR CIDv1 audit receipt linking:
// - Existing baseline receipt `docs/evidence/aiueos-ghsa-triage-20261229.json`
//   (verified unchanged, backward compatible).
// - Live GitHub API security alert queries on `kotoba-lang/aiueos` (2027-01-03):
//   - Dependabot alerts: HTTP 200, total 11, open 0, fixed 11, dismissed 0
//   - Code-scanning alerts: HTTP 404 (no analysis found — unavailable, fail-closed)
//   - Repository security advisories (GHSA): HTTP 200, total 10, all 10 in `triage`
// - Upstream `kotoba-lang/kotoba` main (`10d50297df7ce50e7a4bcc4575d016ea8c4e290a`)
//   remediation status reflecting merged PRs #1036, #1493, and #1495.
//
// Governance invariants:
// - externalDisclosurePerformed=false, advisoryStateMutated=false, proposalOnly=true,
//   requiresOwnerDisclosureGate=true.
// - physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0,
//   hardwareDriversMax=15, zeroSecretsVerified=true.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";
import {
  AIUEOS_GHSA_TRIAGE_CID_TYPE,
  checkAiueosLegacyPathsAbsent,
  DEFAULT_GHSA_TRIAGE_EVIDENCE_REL,
  EXPECTED_GHSA_IDS,
  verifyGhsaTriageReceipt,
  type GhsaTriageReceipt,
} from "./verify-aiueos-ghsa-triage.mts";

export const AIUEOS_GHSA_TRIAGE_SCHEMA_V2 = "aiueos.ghsa-triage-audit-receipt.v2" as const;
export const DEFAULT_GHSA_TRIAGE_V2_REL =
  "docs/evidence/aiueos-ghsa-triage-20270103.json" as const;
export const AIUEOS_MAIN_SHA_20270103 =
  "110952e5af5f68f77a07b482c18725da37f815f9" as const;
export const KOTOBA_MAIN_SHA_20270103 =
  "10d50297df7ce50e7a4bcc4575d016ea8c4e290a" as const;

const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

export class GhsaTriageV2Error extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "GhsaTriageV2Error";
    this.code = code;
  }
}

export interface UpstreamRemediationEntry {
  ghsaId: (typeof EXPECTED_GHSA_IDS)[number];
  vulnId: string;
  githubAdvisoryState: "triage";
  severity: "high" | "medium" | "low";
  upstreamKotobaPr: string;
  upstreamKotobaMergeCommit: string;
  upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision";
  spotCheckEvidence: string;
  proposalOnly: true;
  requiresOwner: true;
}

export interface GhsaTriageV2Payload {
  schema: typeof AIUEOS_GHSA_TRIAGE_SCHEMA_V2;
  receiptCidType: typeof AIUEOS_GHSA_TRIAGE_CID_TYPE;
  auditedAt: string;
  scope: "codex:KOTOBA-1045";
  itemRef: "item:2044";
  repositories: {
    aiueos: {
      repo: "kotoba-lang/aiueos";
      mainSha: typeof AIUEOS_MAIN_SHA_20270103;
      legacyPathsAllAbsent: true;
      presentLegacyPaths: string[];
    };
    kotoba: {
      repo: "kotoba-lang/kotoba";
      mainSha: typeof KOTOBA_MAIN_SHA_20270103;
      auditedReadOnly: true;
    };
  };
  baselineReceipt: {
    path: typeof DEFAULT_GHSA_TRIAGE_EVIDENCE_REL;
    fileSha256: string;
    receiptCid: string;
    dagCborSha256: string;
    baselineVerified: true;
  };
  liveGitHubApiChecks: {
    queriedOn: "2027-01-03";
    dependabotAlerts: {
      endpoint: "repos/kotoba-lang/aiueos/dependabot/alerts";
      httpStatus: 200;
      available: true;
      total: 11;
      open: 0;
      fixed: 11;
      dismissed: 0;
    };
    codeScanningAlerts: {
      endpoint: "repos/kotoba-lang/aiueos/code-scanning/alerts";
      httpStatus: 404;
      available: false;
      unavailableFailClosed: true;
      reason: "no analysis found";
    };
    securityAdvisories: {
      endpoint: "repos/kotoba-lang/aiueos/security-advisories";
      httpStatus: 200;
      available: true;
      total: 10;
      triage: 10;
      otherStates: 0;
    };
  };
  governance: {
    externalDisclosurePerformed: false;
    advisoryStateMutated: false;
    proposalOnly: true;
    requiresOwnerDisclosureGate: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    hardwareGateScore: 0;
    hardwareDriversMax: 15;
    zeroSecretsVerified: true;
  };
  counts: {
    total: 10;
    openDependabotAlerts: 0;
    fixedDependabotAlerts: 11;
    stillInGithubTriageState: 10;
    remediatedUpstreamKotoba: 10;
    stillLiveInAiueos: 0;
  };
  upstreamRemediations: UpstreamRemediationEntry[];
  note: string;
}

export interface GhsaTriageV2Receipt extends GhsaTriageV2Payload {
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

const UPSTREAM_REMEDIATIONS: readonly UpstreamRemediationEntry[] = [
  {
    ghsaId: "GHSA-hmjq-6vrc-w2mv",
    vulnId: "VULN-001",
    githubAdvisoryState: "triage",
    severity: "high",
    upstreamKotobaPr: "kotoba-lang/kotoba#1493",
    upstreamKotobaMergeCommit: "7762b59a859c6ea0b9081e7d862f7ed53f4e275d",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "tls13-x509.kotoba present (19117 B); ecdsa-p256-sha256-verify-v1.edn line 32 records :trusts-caller-for [:none-for-tls13-chain-der-san-or-workspace-size].",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-fhrw-h8xq-q37h",
    vulnId: "VULN-002",
    githubAdvisoryState: "triage",
    severity: "high",
    upstreamKotobaPr: "kotoba-lang/kotoba#1493",
    upstreamKotobaMergeCommit: "7762b59a859c6ea0b9081e7d862f7ed53f4e275d",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "tls13-cert.kotoba (12400 B) and tls13-x509.kotoba (19117 B) updated with strict DER/X.509 parsing.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-2jcq-p9fx-g4qc",
    vulnId: "VULN-006",
    githubAdvisoryState: "triage",
    severity: "high",
    upstreamKotobaPr: "kotoba-lang/kotoba#1493",
    upstreamKotobaMergeCommit: "7762b59a859c6ea0b9081e7d862f7ed53f4e275d",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "tls13-san.kotoba present (10995 B) implementing RFC 6125 dNSName/iPAddress SAN verification.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-ff8q-j2vf-r244",
    vulnId: "VULN-003",
    githubAdvisoryState: "triage",
    severity: "medium",
    upstreamKotobaPr: "kotoba-lang/kotoba#1495",
    upstreamKotobaMergeCommit: "92b370caa9d1ec16a75221d2743cf3d78a3701d5",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "dhcp-build.kotoba line 59 refuses xid 0 and retired constant 2715835840 (0xa1e05dc0); pci.c line 3223 checks xid != 0 && xid != 0xa1e05dc0U.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-fwfm-x97q-qg47",
    vulnId: "VULN-004",
    githubAdvisoryState: "triage",
    severity: "medium",
    upstreamKotobaPr: "kotoba-lang/kotoba#1495",
    upstreamKotobaMergeCommit: "92b370caa9d1ec16a75221d2743cf3d78a3701d5",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "pci.c line 3210 rejects retired fixed ISNs 0xa1e00000U, 0xa1e01000U, and 0xa1e02000U.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-cprw-qphh-q5xr",
    vulnId: "VULN-005",
    githubAdvisoryState: "triage",
    severity: "medium",
    upstreamKotobaPr: "kotoba-lang/kotoba#1495",
    upstreamKotobaMergeCommit: "92b370caa9d1ec16a75221d2743cf3d78a3701d5",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "dns-query.kotoba line 56 and dns-answer.kotoba line 101 enforce txid in 1..65535 and refuse retired constant 41440 (0xa1e0); pci.c line 3240 checks txid != 0 && txid != 0xa1e0U.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-gpw2-4c9r-pwr4",
    vulnId: "VULN-009",
    githubAdvisoryState: "triage",
    severity: "medium",
    upstreamKotobaPr: "kotoba-lang/kotoba#1493",
    upstreamKotobaMergeCommit: "7762b59a859c6ea0b9081e7d862f7ed53f4e275d",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "tls13.c lines 75-77 and 926 add _Static_assert workspace bounds; lines 410, 508, 650, 927 use aiueos_tls13_ecdsa_verify_checked with sizeof(ecdsa_ws)/sizeof(ws).",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-gm6x-5pv7-2jjc",
    vulnId: "VULN-007",
    githubAdvisoryState: "triage",
    severity: "low",
    upstreamKotobaPr: "kotoba-lang/kotoba#1495",
    upstreamKotobaMergeCommit: "92b370caa9d1ec16a75221d2743cf3d78a3701d5",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "wm-hit.kotoba line 19 enforces canonical non-negative bounded coordinates 0 <= v <= 16384 with zero upper 32 bits.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-4gqh-7q9r-fqpf",
    vulnId: "VULN-008",
    githubAdvisoryState: "triage",
    severity: "low",
    upstreamKotobaPr: "kotoba-lang/kotoba#1495",
    upstreamKotobaMergeCommit: "92b370caa9d1ec16a75221d2743cf3d78a3701d5",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "kbd-reap.kotoba lines 20-21 permit only EV_SYN (0,0,0) and EV_KEY (1 <= code <= 767, value <= 2), recycling and rejecting invalid events.",
    proposalOnly: true,
    requiresOwner: true,
  },
  {
    ghsaId: "GHSA-ggpq-3qpq-qpjq",
    vulnId: "VULN-010",
    githubAdvisoryState: "triage",
    severity: "low",
    upstreamKotobaPr: "kotoba-lang/kotoba#1036; kotoba-lang/kotoba#1493",
    upstreamKotobaMergeCommit: "e939efc92757c494de7a724fff9c1677a5f62c59",
    upstreamStatusAt10d50297: "remediated-upstream-awaiting-owner-triage-decision",
    spotCheckEvidence:
      "tls13-verify.kotoba present (7166 B); stale prose in ecdsa-p256-sha256-verify-v1.edn line 11 updated in #1493 to document Kotoba-side enforcement.",
    proposalOnly: true,
    requiresOwner: true,
  },
];

export function buildGhsaTriageV2Receipt(repoRoot: string): GhsaTriageV2Receipt {
  const legacy = checkAiueosLegacyPathsAbsent(repoRoot);
  if (!legacy.allAbsent) {
    throw new GhsaTriageV2Error(
      "ERR_LEGACY_AIUEOS_PATH_PRESENT",
      `Unexpected legacy vulnerable path(s): ${legacy.presentPaths.join(", ")}`,
    );
  }
  const basePath = resolve(repoRoot, DEFAULT_GHSA_TRIAGE_EVIDENCE_REL);
  const baseRaw = readFileSync(basePath, "utf8");
  assertNoSecretMaterialInReceipt(baseRaw);
  const base = JSON.parse(baseRaw) as GhsaTriageReceipt;
  const baseCheck = verifyGhsaTriageReceipt(base, repoRoot);

  const payload: GhsaTriageV2Payload = {
    schema: AIUEOS_GHSA_TRIAGE_SCHEMA_V2,
    receiptCidType: AIUEOS_GHSA_TRIAGE_CID_TYPE,
    auditedAt: "2027-01-03",
    scope: "codex:KOTOBA-1045",
    itemRef: "item:2044",
    repositories: {
      aiueos: {
        repo: "kotoba-lang/aiueos",
        mainSha: AIUEOS_MAIN_SHA_20270103,
        legacyPathsAllAbsent: true,
        presentLegacyPaths: [],
      },
      kotoba: {
        repo: "kotoba-lang/kotoba",
        mainSha: KOTOBA_MAIN_SHA_20270103,
        auditedReadOnly: true,
      },
    },
    baselineReceipt: {
      path: DEFAULT_GHSA_TRIAGE_EVIDENCE_REL,
      fileSha256: sha256File(basePath),
      receiptCid: baseCheck.receiptCid,
      dagCborSha256: baseCheck.dagCborSha256,
      baselineVerified: true,
    },
    liveGitHubApiChecks: {
      queriedOn: "2027-01-03",
      dependabotAlerts: {
        endpoint: "repos/kotoba-lang/aiueos/dependabot/alerts",
        httpStatus: 200,
        available: true,
        total: 11,
        open: 0,
        fixed: 11,
        dismissed: 0,
      },
      codeScanningAlerts: {
        endpoint: "repos/kotoba-lang/aiueos/code-scanning/alerts",
        httpStatus: 404,
        available: false,
        unavailableFailClosed: true,
        reason: "no analysis found",
      },
      securityAdvisories: {
        endpoint: "repos/kotoba-lang/aiueos/security-advisories",
        httpStatus: 200,
        available: true,
        total: 10,
        triage: 10,
        otherStates: 0,
      },
    },
    governance: {
      externalDisclosurePerformed: false,
      advisoryStateMutated: false,
      proposalOnly: true,
      requiresOwnerDisclosureGate: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      hardwareGateScore: 0,
      hardwareDriversMax: 15,
      zeroSecretsVerified: true,
    },
    counts: {
      total: 10,
      openDependabotAlerts: 0,
      fixedDependabotAlerts: 11,
      stillInGithubTriageState: 10,
      remediatedUpstreamKotoba: 10,
      stillLiveInAiueos: 0,
    },
    upstreamRemediations: UPSTREAM_REMEDIATIONS.map((entry) => structuredClone(entry)),
    note:
      "2027-01-03 live GHSA/Dependabot re-check on kotoba-lang/aiueos (0 open / 11 fixed Dependabot alerts; code-scanning HTTP 404 unavailable fail-closed; 10/10 GHSA advisories remain in triage with zero external mutation) and read-only spot-check of upstream kotoba-lang/kotoba main 10d50297 confirming PRs #1036, #1493, and #1495 remediations. Proposal-only awaiting owner disclosure/triage gate.",
  };

  assertNoSecretMaterialInReceipt(payload);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const receipt: GhsaTriageV2Receipt = {
    ...payload,
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
  assertNoSecretMaterialInReceipt(receipt);
  return receipt;
}

export function verifyGhsaTriageV2Receipt(
  receipt: unknown,
  repoRoot: string,
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  baselineReceiptCid: string;
  openDependabotAlerts: number;
  remediatedUpstreamKotoba: number;
} {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new GhsaTriageV2Error("ERR_INVALID_RECEIPT", "Receipt must be a JSON object.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  const r = receipt as Record<string, unknown>;
  if (r.schema !== AIUEOS_GHSA_TRIAGE_SCHEMA_V2) {
    throw new GhsaTriageV2Error(
      "ERR_BAD_SCHEMA",
      `Expected ${AIUEOS_GHSA_TRIAGE_SCHEMA_V2}, got ${String(r.schema)}.`,
    );
  }
  if (r.receiptCidType !== AIUEOS_GHSA_TRIAGE_CID_TYPE) {
    throw new GhsaTriageV2Error(
      "ERR_BAD_CID_TYPE",
      `Expected ${AIUEOS_GHSA_TRIAGE_CID_TYPE}.`,
    );
  }
  if (typeof r.receiptCid !== "string" || !CIDV1_BASE32_REGEX.test(r.receiptCid)) {
    throw new GhsaTriageV2Error("ERR_BAD_CID", "Invalid DAG-CBOR CIDv1.");
  }

  const { receiptCid, dagCborSha256, dagCborByteLength, ...unsignedPayload } = r;
  const computed = computeDagCborCidV1(unsignedPayload as unknown as DagCborValue);
  if (
    computed.cid !== receiptCid ||
    computed.sha256Hex !== dagCborSha256 ||
    computed.cborBytes.byteLength !== dagCborByteLength
  ) {
    throw new GhsaTriageV2Error(
      "ERR_CID_MISMATCH",
      `CID mismatch: expected ${computed.cid}, got ${String(receiptCid)}.`,
    );
  }

  const gov = r.governance as Record<string, unknown> | undefined;
  if (
    !gov ||
    gov.externalDisclosurePerformed !== false ||
    gov.advisoryStateMutated !== false ||
    gov.proposalOnly !== true ||
    gov.requiresOwnerDisclosureGate !== true ||
    gov.physicalScorePct !== 0 ||
    gov.strictHardwareVerified !== false ||
    gov.hardwareGateScore !== 0 ||
    typeof gov.hardwareDriversMax !== "number" ||
    gov.hardwareDriversMax > 15 ||
    gov.zeroSecretsVerified !== true
  ) {
    throw new GhsaTriageV2Error(
      "ERR_GOVERNANCE_VIOLATION",
      "Governance or KOTOBA-296 anti-inflation invariants violated.",
    );
  }

  const api = r.liveGitHubApiChecks as {
    dependabotAlerts?: Record<string, unknown>;
    codeScanningAlerts?: Record<string, unknown>;
    securityAdvisories?: Record<string, unknown>;
  } | undefined;
  if (
    !api?.dependabotAlerts ||
    api.dependabotAlerts.httpStatus !== 200 ||
    !api.codeScanningAlerts ||
    (api.codeScanningAlerts.available === false &&
      api.codeScanningAlerts.unavailableFailClosed !== true) ||
    !api.securityAdvisories ||
    api.securityAdvisories.httpStatus !== 200
  ) {
    throw new GhsaTriageV2Error(
      "ERR_API_CHECK_VIOLATION",
      "GitHub API alert checks must remain fail-closed when unavailable.",
    );
  }

  const liveLegacy = checkAiueosLegacyPathsAbsent(repoRoot);
  if (!liveLegacy.allAbsent) {
    throw new GhsaTriageV2Error(
      "ERR_LEGACY_AIUEOS_PATH_PRESENT",
      `Legacy vulnerable path(s) present: ${liveLegacy.presentPaths.join(", ")}`,
    );
  }

  const list = r.upstreamRemediations;
  if (!Array.isArray(list)) {
    throw new GhsaTriageV2Error("ERR_BAD_REMEDIATIONS", "upstreamRemediations must be an array.");
  }
  const seen = new Set<string>();
  const expectedSet = new Set<string>(EXPECTED_GHSA_IDS);
  for (const item of list) {
    const entry = item as Record<string, unknown>;
    const id = entry.ghsaId;
    if (typeof id !== "string" || !expectedSet.has(id)) {
      throw new GhsaTriageV2Error("ERR_UNEXPECTED_GHSA", `Unexpected ghsaId: ${String(id)}`);
    }
    if (seen.has(id)) {
      throw new GhsaTriageV2Error("ERR_DUPLICATE_GHSA", `Duplicate ghsaId: ${id}`);
    }
    seen.add(id);
    if (entry.proposalOnly !== true || entry.requiresOwner !== true) {
      throw new GhsaTriageV2Error(
        "ERR_ACTION_NOT_PROPOSAL_ONLY",
        `Entry ${id} must remain proposalOnly=true and requiresOwner=true.`,
      );
    }
  }
  for (const expected of EXPECTED_GHSA_IDS) {
    if (!seen.has(expected)) {
      throw new GhsaTriageV2Error("ERR_MISSING_GHSA", `Missing ghsaId: ${expected}`);
    }
  }

  const baseRef = r.baselineReceipt as Record<string, unknown> | undefined;
  const basePath = resolve(repoRoot, DEFAULT_GHSA_TRIAGE_EVIDENCE_REL);
  const actualBaseSha = sha256File(basePath);
  const actualBase = JSON.parse(readFileSync(basePath, "utf8")) as GhsaTriageReceipt;
  const baseCheck = verifyGhsaTriageReceipt(actualBase, repoRoot);
  if (
    !baseRef ||
    baseRef.path !== DEFAULT_GHSA_TRIAGE_EVIDENCE_REL ||
    baseRef.fileSha256 !== actualBaseSha ||
    baseRef.receiptCid !== baseCheck.receiptCid ||
    baseRef.dagCborSha256 !== baseCheck.dagCborSha256
  ) {
    throw new GhsaTriageV2Error(
      "ERR_BASELINE_BINDING_MISMATCH",
      "Baseline 20261229 receipt binding mismatch.",
    );
  }

  return {
    verified: true,
    receiptCid: String(receiptCid),
    dagCborSha256: String(dagCborSha256),
    baselineReceiptCid: baseCheck.receiptCid,
    openDependabotAlerts: Number(api.dependabotAlerts.open),
    remediatedUpstreamKotoba: list.length,
  };
}

function main(): void {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      "dry-run": { type: "boolean", default: false },
      write: { type: "string" },
      verify: { type: "string" },
      "repo-root": { type: "string" },
    },
    strict: true,
  });
  const repoRoot = resolve(values["repo-root"] ?? process.cwd());
  const modes = [values["dry-run"] === true, values.write !== undefined, values.verify !== undefined].filter(Boolean);
  if (modes.length !== 1) {
    throw new GhsaTriageV2Error(
      "ERR_INVALID_ARGS",
      "Specify exactly one of --dry-run, --write <path>, or --verify <path>.",
    );
  }

  if (values["dry-run"]) {
    process.stdout.write(`${JSON.stringify(buildGhsaTriageV2Receipt(repoRoot), null, 2)}\n`);
    return;
  }
  if (values.write !== undefined) {
    const outPath = resolve(repoRoot, values.write || DEFAULT_GHSA_TRIAGE_V2_REL);
    const receipt = buildGhsaTriageV2Receipt(repoRoot);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    process.stdout.write(
      `${JSON.stringify({ written: outPath, receiptCid: receipt.receiptCid, dagCborSha256: receipt.dagCborSha256, dagCborByteLength: receipt.dagCborByteLength }, null, 2)}\n`,
    );
    return;
  }
  const parsed = JSON.parse(readFileSync(resolve(repoRoot, values.verify!), "utf8")) as unknown;
  process.stdout.write(`${JSON.stringify(verifyGhsaTriageV2Receipt(parsed, repoRoot), null, 2)}\n`);
}

if (import.meta.main) {
  try {
    main();
  } catch (err) {
    const code = err instanceof GhsaTriageV2Error ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = 2;
  }
}
