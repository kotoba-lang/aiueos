// AIUEOS 10 Triage Security Advisories Audit & Verifier
// (item:1652 / codex:KOTOBA-1045).
//
// Seals and fail-closed verifies a machine-readable DAG-CBOR CIDv1 audit
// receipt covering all 10 `triage` GitHub Security Advisories in
// `kotoba-lang/aiueos` against both current `kotoba-lang/aiueos` `main`
// (shell repo post #536 split) and read-only `kotoba-lang/kotoba` `main`
// (`lib/kotoba.aiueos/`, post #1489).
//
// Governance invariants:
// - Strictly proposal-only for GHSA state transitions (`externalDisclosurePerformed: false`,
//   `advisoryStateMutated: false`, `requiresOwnerDisclosureGate: true`).
// - Zero maturity/hardware score inflation (`physicalScorePct: 0`,
//   `strictHardwareVerified: false`, `hardwareGateScore: 0`,
//   `hardwareDriversMax: 15`).
// - Zero secret leakage (`ADR-0093`).

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";

export const AIUEOS_GHSA_TRIAGE_SCHEMA = "aiueos.ghsa-triage-audit-receipt.v1" as const;
export const AIUEOS_GHSA_TRIAGE_CID_TYPE = ":cid/aiueos-ghsa-triage-audit-receipt" as const;
export const DEFAULT_GHSA_TRIAGE_EVIDENCE_REL =
  "docs/evidence/aiueos-ghsa-triage-20261229.json" as const;

export const AIUEOS_MAIN_SHA = "764d9a7ff499feef40e14d607c2c1d449e7de5d9" as const;
export const KOTOBA_MAIN_SHA = "d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49" as const;
export const SHELL_SPLIT_COMMIT = "c5076220dda9b4d518fc36119b58e907307af3e6" as const;
export const KOTOBA_IMPORT_COMMIT = "38654600c" as const;

export const EXPECTED_GHSA_IDS = [
  "GHSA-hmjq-6vrc-w2mv",
  "GHSA-fhrw-h8xq-q37h",
  "GHSA-2jcq-p9fx-g4qc",
  "GHSA-ff8q-j2vf-r244",
  "GHSA-fwfm-x97q-qg47",
  "GHSA-cprw-qphh-q5xr",
  "GHSA-gpw2-4c9r-pwr4",
  "GHSA-gm6x-5pv7-2jjc",
  "GHSA-4gqh-7q9r-fqpf",
  "GHSA-ggpq-3qpq-qpjq",
] as const;

export const LEGACY_AIUEOS_VULNERABLE_PATHS = [
  "os/aiueos/kernel/tls13.c",
  "os/aiueos/kernel/pci.c",
  "os/aiueos/kotoba/wm-hit.kotoba",
  "os/aiueos/kotoba/ecdsa-p256.kotoba",
] as const;

export type GhsaClassification =
  | "fixed-in-aiueos"
  | "migrated-or-fixed-upstream"
  | "still-live-in-aiueos"
  | "still-live-upstream-kotoba";

export type RecommendedGhsaState =
  | "keep-triage-track-upstream"
  | "close-superseded-resolved-upstream";

export interface GhsaAuditEntry {
  ghsaId: (typeof EXPECTED_GHSA_IDS)[number];
  vulnId: string;
  ghsaState: "triage";
  ghsaSeverity: "high" | "medium" | "low";
  descriptionSeverityNote?: string;
  cweIds: string[];
  summary: string;
  vulnerableVersionRange: string;
  createdAt: string;
  updatedAt: string;
  classification: GhsaClassification;
  historicalAiueosPath: string;
  migrationProof: string;
  upstreamKotobaEvidence: {
    files: string[];
    lines: string;
    observed: string;
    relatedPrs: string[];
  };
  remediationSpec: string;
  recommendedGhsaAction: {
    recommendedState: RecommendedGhsaState;
    proposalOnly: true;
    requiresOwner: true;
    rationale: string;
  };
}

export interface GhsaLegacyPathCheck {
  legacyPathsChecked: string[];
  presentPaths: string[];
  allAbsent: boolean;
}

export interface GhsaTriageGovernance {
  externalDisclosurePerformed: false;
  advisoryStateMutated: false;
  proposalOnly: true;
  requiresOwnerDisclosureGate: true;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  hardwareGateScore: 0;
  hardwareDriversMax: 15;
  zeroSecretsVerified: true;
}

export interface GhsaTriageCounts {
  total: number;
  fixedInAiueos: number;
  stillLiveInAiueos: number;
  migratedOrFixedUpstream: number;
  stillLiveUpstreamKotoba: number;
  bySeverity: {
    high: number;
    medium: number;
    low: number;
  };
}

export interface GhsaTriageUnsignedPayload {
  schema: typeof AIUEOS_GHSA_TRIAGE_SCHEMA;
  receiptCidType: typeof AIUEOS_GHSA_TRIAGE_CID_TYPE;
  auditedAt: string;
  scope: string;
  itemRef: string;
  repositories: {
    aiueos: {
      repo: "kotoba-lang/aiueos";
      mainSha: string;
      shellSplitPr: string;
      shellSplitCommit: string;
      securityAdvisoriesDirPresent: boolean;
      movedFilesNote: string;
    };
    kotoba: {
      repo: "kotoba-lang/kotoba";
      mainSha: string;
      libraryImportPr: string;
      libraryImportCommit: string;
      auditedReadOnly: true;
    };
  };
  legacyPathCheck: GhsaLegacyPathCheck;
  governance: GhsaTriageGovernance;
  counts: GhsaTriageCounts;
  historicalSecurityRecords: {
    aiueosPrs: string[];
    aiueosIssues: string[];
    kotobaPrs: string[];
    note: string;
  };
  advisories: GhsaAuditEntry[];
}

export interface GhsaTriageReceipt extends GhsaTriageUnsignedPayload {
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export class GhsaTriageError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "GhsaTriageError";
    this.code = code;
  }
}

export function checkAiueosLegacyPathsAbsent(repoRoot: string): GhsaLegacyPathCheck {
  const presentPaths: string[] = [];
  for (const rel of LEGACY_AIUEOS_VULNERABLE_PATHS) {
    if (existsSync(resolve(repoRoot, rel))) {
      presentPaths.push(rel);
    }
  }
  return {
    legacyPathsChecked: [...LEGACY_AIUEOS_VULNERABLE_PATHS],
    presentPaths,
    allAbsent: presentPaths.length === 0,
  };
}

const CANONICAL_ADVISORIES: readonly GhsaAuditEntry[] = [
  {
    ghsaId: "GHSA-hmjq-6vrc-w2mv",
    vulnId: "VULN-001",
    ghsaState: "triage",
    ghsaSeverity: "high",
    cweIds: ["CWE-295", "CWE-297", "CWE-322"],
    summary: "VULN-001: TLS 1.3 Certificate Chain Validation Bypass",
    vulnerableVersionRange: "main branch (commit 1434715 and later)",
    createdAt: "2026-08-25T02:04:00Z",
    updatedAt: "2026-09-01T02:26:11Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/tls13.c:376-421",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); byte-identical import to kotoba-lang/kotoba lib/kotoba.aiueos/ via #904 (38654600c).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/tls13.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/tls13-cert.kotoba",
        "lib/kotoba.aiueos/os/aiueos/contracts/ecdsa-p256-sha256-verify-v1.edn",
      ],
      lines: "tls13.c:364-369; tls13-cert.kotoba:23-27; ecdsa-p256-sha256-verify-v1.edn:25",
      observed:
        "parse_certificate only checks handshake type 0x0b and length before calling find_p256_point; contract explicitly lists :trusts-caller-for [:certificate-chain-to-anchor]. No CA signature verification, trust-anchor chain check, notBefore/notAfter expiry validation, or SPKI pinning is implemented.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1026"],
    },
    remediationSpec:
      "Implement a Kotoba X.509/SPKI chain verifier (tls13-x509-verify.kotoba) checking DER chain to a pinned trust anchor (or pinned SPKI SHA-256 for fixed endpoints), BasicConstraints/KeyUsage, and validity window; invoke fail-closed in parse_certificate with negative tests for self-signed, untrusted-CA, and expired certificates.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Defect remains live in kotoba-lang/kotoba main (d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49); keep triage open until upstream X.509 chain verification lands and owner approves state transition.",
    },
  },
  {
    ghsaId: "GHSA-fhrw-h8xq-q37h",
    vulnId: "VULN-002",
    ghsaState: "triage",
    ghsaSeverity: "high",
    cweIds: ["CWE-295", "CWE-347", "CWE-1285"],
    summary: "VULN-002: TLS 1.3 Certificate Parsing - DER Pattern Matching Without Structure Validation",
    vulnerableVersionRange: "main branch (commit 1434715 and later)",
    createdAt: "2026-08-25T02:56:05Z",
    updatedAt: "2026-09-02T01:10:18Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/tls13.c:331-349",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); imported in kotoba#904 and extracted verbatim into Kotoba in kotoba#1026 (165756e69637c0e29eb0eeebb6f042044612a795).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kotoba/tls13-cert.kotoba",
        "lib/kotoba.aiueos/os/aiueos/kernel/tls13.c",
      ],
      lines: "tls13-cert.kotoba:15-27; tls13.c:360-369",
      observed:
        "prefix-at? and scan linearly scan bytes 0..n-91 of the raw TLS Certificate handshake message for the 27-byte P-256 SPKI prefix without parsing CertificateEntry length framing or X.509 Certificate/TBSCertificate/subjectPublicKeyInfo ASN.1 DER TLV structure.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1026"],
    },
    remediationSpec:
      "Replace linear byte scanning in tls13-cert.kotoba with a strict canonical definite-length ASN.1 DER TLV parser walking Certificate message -> first CertificateEntry -> SEQUENCE(Certificate) -> SEQUENCE(TBSCertificate) -> ordered fields to subjectPublicKeyInfo, validating exact id-ecPublicKey and secp256r1 OIDs and adding negative tests with spoofed prefixes inside extensions/SAN.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Raw byte-pattern scanning persists in upstream kotoba tls13-cert.kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49; keep triage open pending upstream ASN.1 DER fix.",
    },
  },
  {
    ghsaId: "GHSA-2jcq-p9fx-g4qc",
    vulnId: "VULN-006",
    ghsaState: "triage",
    ghsaSeverity: "high",
    cweIds: ["CWE-297"],
    summary: "VULN-006: TLS 1.3 No Hostname Verification",
    vulnerableVersionRange: "main branch (commit 1b1ff18 and later)",
    createdAt: "2026-08-26T05:09:24Z",
    updatedAt: "2026-10-07T00:34:58Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/tls13.c:66-76",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); ClientHello builder extracted in kotoba#1033 (5c25a80fbe0c1628d4e495314174d4c5942c806f).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/tls13.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/tls13-hello.kotoba",
        "lib/kotoba.aiueos/os/aiueos/kernel/pci.c",
      ],
      lines: "tls13.c:107-108,147,206-218,364-369; tls13-hello.kotoba:20; pci.c:5545,6183",
      observed:
        "configured_host/default_host (kotobase.net or api.murakumo.cloud) is sent in ClientHello SNI only; parse_certificate and tls13-cert.kotoba never extract subjectAltName dNSName entries or verify hostname agreement before setting have_leaf_pub = 1.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1033"],
    },
    remediationSpec:
      "Parse leaf X.509 subjectAltName (OID 2.5.29.17, dNSName tag 0x82) inside the Kotoba certificate verifier and enforce RFC 6125 exact and single-label wildcard hostname matching against the SNI host before accepting leaf_pub; add negative tests for hostname mismatch and invalid wildcards.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "SNI hostname verification against the leaf certificate is still absent in upstream kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-ff8q-j2vf-r244",
    vulnId: "VULN-003",
    ghsaState: "triage",
    ghsaSeverity: "medium",
    cweIds: ["CWE-330"],
    summary: "VULN-003: DHCP Transaction ID Predictability",
    vulnerableVersionRange: "main branch (commit f6bfd05 and later)",
    createdAt: "2026-08-26T02:10:56Z",
    updatedAt: "2026-09-02T03:31:33Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/pci.c:1971",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); DHCP frame builder extracted in kotoba#1065 (b9ed754957bb0025a79688f4f551e84039d8f8ac).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/pci.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/dhcp-build.kotoba",
      ],
      lines: "pci.c:4471,4604; dhcp-build.kotoba:31",
      observed:
        "pci.c still defines #define NET_DHCP_XID 0xa1e05dc0U and passes it to kotoba_aiueos_dhcp_reply_valid; dhcp-build.kotoba hardcodes literal 2715835840 (0xa1e05dc0) at offset 46 with no xid argument.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1065", "kotoba-lang/kotoba#1120"],
    },
    remediationSpec:
      "Draw a fresh 32-bit random DHCP XID per exchange from virtio_rng or aiueos_cpu_random_bytes (fail-closed if RNG unavailable), pass it into both kotoba_aiueos_dhcp_build (via parameter/record) and kotoba_aiueos_dhcp_reply_valid, and add tests confirming non-constant XID generation and mismatch rejection.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Hardcoded DHCP XID 0xa1e05dc0 remains live in upstream kotoba pci.c and dhcp-build.kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-fwfm-x97q-qg47",
    vulnId: "VULN-004",
    ghsaState: "triage",
    ghsaSeverity: "medium",
    cweIds: ["CWE-330"],
    summary: "VULN-004: TCP Initial Sequence Number Predictability",
    vulnerableVersionRange: "main branch (commit 7f73ae5 and later)",
    createdAt: "2026-08-26T04:24:33Z",
    updatedAt: "2026-09-03T02:14:57Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/pci.c:1693",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); imported into kotoba-lang/kotoba via #904 (38654600c).",
    upstreamKotobaEvidence: {
      files: ["lib/kotoba.aiueos/os/aiueos/kernel/pci.c"],
      lines: "pci.c:3205,3359-3418,4680,4923-4945,5504,6155,6174-6176",
      observed:
        "All three TCP paths use predictable ISNs: NET_TCP_ISN = 0xa1e00000U, NET_CLOUD_ISN = 0xa1e01000U (TLS:443), and RTL_DIRECT_ISN = 0xa1e02000U with deterministic offset (lane << 16) + lane, even though aiueos_cpu_random_bytes is already called at pci.c:6174-6176.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1120"],
    },
    remediationSpec:
      "Generate per-connection cryptographic 32-bit TCP ISNs (RFC 6528) and randomized ephemeral local ports from virtio_rng or aiueos_cpu_random_bytes across net_tcp_probe, net_tcp_cloud_probe, and rtl8125_direct_tls_attempt.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Constant/deterministic ISNs remain live on all three upstream TCP probe paths in kotoba pci.c at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-cprw-qphh-q5xr",
    vulnId: "VULN-005",
    ghsaState: "triage",
    ghsaSeverity: "medium",
    cweIds: ["CWE-346"],
    summary: "VULN-005: DNS Response Acceptance Without Validation",
    vulnerableVersionRange: "main branch (commit 39f14a8 and later)",
    createdAt: "2026-08-26T04:49:18Z",
    updatedAt: "2026-09-04T02:12:25Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/pci.c:2278-2325",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); extracted to dns-query.kotoba in kotoba#1063 (daa2b4366dc1d2b0bc2fdda078012ab423b5aa74) and dns-answer.kotoba in kotoba#1058 (3569d11c142bc3b5fbfae38d2293a6fdb8612e03).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/pci.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/dns-query.kotoba",
        "lib/kotoba.aiueos/os/aiueos/kotoba/dns-answer.kotoba",
      ],
      lines: "pci.c:4672; dns-query.kotoba:33-34; dns-answer.kotoba:49,53,55,62",
      observed:
        "Nuance verified: dns-answer.kotoba does verify source IP equals queried DNS server (line 62), server source port, and client destination port 49154 (line 53). However TXID 41440 (0xa1e0) and client port 49154 remain hardcoded constants, UDP checksum 0 is accepted (line 55), TTL/bogon A-record bounds are absent, and neither DNSSEC nor DoT (TLS 1.3 port 853) is enforced.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1058", "kotoba-lang/kotoba#1063"],
    },
    remediationSpec:
      "Parameterize dns-query.kotoba and dns-answer.kotoba with RNG-derived 16-bit txid and ephemeral client_port, require non-zero valid UDP checksum, validate TTL and reject bogon/non-unicast external A answers, and migrate external resolution to DoT (TLS 1.3 port 853 + SPKI pin) or DNSSEC.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Constant TXID/source-port, optional UDP checksum, and missing TTL/DNSSEC/DoT validation remain live in upstream kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-gpw2-4c9r-pwr4",
    vulnId: "VULN-009",
    ghsaState: "triage",
    ghsaSeverity: "medium",
    descriptionSeverityNote:
      "GitHub advisory metadata lists medium; advisory description classifies severity as LOW (maintainability).",
    cweIds: ["CWE-131"],
    summary: "VULN-009: ECDSA P-256 Workspace Size Not Enforced at Call Site",
    vulnerableVersionRange: "main branch (commit 1434715 and later)",
    createdAt: "2026-08-26T05:46:06Z",
    updatedAt: "2026-09-01T02:33:51Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/tls13.c:411-421",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); ECDSA object moved to Amu native route in kotoba#1151 (26c99338ed15a2e5205fe8be75dca030e9f018bb).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/tls13.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/ecdsa-p256.kotoba",
      ],
      lines: "tls13.c:69,229,319,390-391,559,666-670; ecdsa-p256.kotoba:561-564",
      observed:
        "tls13.c passes literal 2048 at lines 391, 667, and 670 instead of sizeof(ecdsa_ws)/sizeof(ws), contrasting with sizeof(sha_ws) (line 229) and sizeof x_ws (lines 319, 559). Callee ecdsa-p256.kotoba already enforces (< workspace-length 2048) -> 0 at line 562 and both static buffers are 2048 bytes, confirming low maintainability impact.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1151"],
    },
    remediationSpec:
      "Replace hardcoded 2048 literals at tls13.c:391,667,670 with sizeof(ecdsa_ws) and sizeof(ws), and add _Static_assert(sizeof(ecdsa_ws) >= 2048) and _Static_assert(sizeof(ws) >= 2048).",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Trivial hardening remains unapplied in upstream kotoba tls13.c at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49; close after the sizeof/_Static_assert cleanup lands upstream.",
    },
  },
  {
    ghsaId: "GHSA-gm6x-5pv7-2jjc",
    vulnId: "VULN-007",
    ghsaState: "triage",
    ghsaSeverity: "low",
    cweIds: ["CWE-20"],
    summary: "VULN-007: Guest WM Hit-Testing - Integer Comparison Without Bounds on Inputs",
    vulnerableVersionRange: "main branch (commit dee49eb and later)",
    createdAt: "2026-08-26T05:19:55Z",
    updatedAt: "2026-09-29T02:54:57Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kotoba/wm-hit.kotoba:34-54",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); ported to Amu native route in kotoba#1114 (daa39bbe2ae25dd816d9e1510bb6d7aa63d3e6ac) with predicate unchanged.",
    upstreamKotobaEvidence: {
      files: ["lib/kotoba.aiueos/os/aiueos/kotoba/wm-hit.kotoba"],
      lines: "wm-hit.kotoba:38-59",
      observed:
        "kotoba_aiueos_wm_hit still omits explicit entry upper-bound validation on px, py, and surface count n (e.g., px/py <= 65535, n <= max_surfaces). Extreme values fail closed to 0 today via rectangle comparisons, so impact remains low defense-in-depth.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1114"],
    },
    remediationSpec:
      "Add explicit entry guards in wm-hit.kotoba rejecting px < 0, px > 65535, py < 0, py > 65535, n < 2, or n > 64 with 0; rebuild wm-hit.o and add extreme-coordinate vectors to scripts/wm-hit-native-diff/driver.c and contracts/wm-hit-v1.edn.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Defense-in-depth entry bound checks are not yet present in upstream kotoba wm-hit.kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-4gqh-7q9r-fqpf",
    vulnId: "VULN-008",
    ghsaState: "triage",
    ghsaSeverity: "low",
    cweIds: ["CWE-20"],
    summary: "VULN-008: Virtio Input Event Queue - No Keycode Validation",
    vulnerableVersionRange: "main branch (commit 0fe2533 and later)",
    createdAt: "2026-08-26T05:27:58Z",
    updatedAt: "2026-09-30T01:54:59Z",
    classification: "still-live-upstream-kotoba",
    historicalAiueosPath: "os/aiueos/kernel/pci.c:1143-1154",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); runtime keyboard reap extracted to kbd-reap.kotoba in kotoba#1076 (368643d2e012458dc8630c1b0503f3bcc3436173).",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kernel/pci.c",
        "lib/kotoba.aiueos/os/aiueos/kotoba/kbd-reap.kotoba",
      ],
      lines: "pci.c:2337-2340; kbd-reap.kotoba:13-19",
      observed:
        "Boot peek in pci.c:2337 checks only ev->type != 1 || ev->value > 2, forwarding any ev->code including 0 and > 248. Runtime kbd-reap.kotoba:16 rejects code == 0 but accepts any uint16_t 1..65535 without upper-bound or restricted-key filtering.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1076"],
    },
    remediationSpec:
      "Enforce valid evdev keycode bounds (1 <= code <= 248, excluding policy-restricted keys such as KEY_SYSRQ) in both kbd-reap.kotoba:16 and pci.c:2337, accompanied by negative unit tests.",
    recommendedGhsaAction: {
      recommendedState: "keep-triage-track-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Missing upper-bound keycode validation persists in both upstream kotoba pci.c and kbd-reap.kotoba at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
  },
  {
    ghsaId: "GHSA-ggpq-3qpq-qpjq",
    vulnId: "VULN-010",
    ghsaState: "triage",
    ghsaSeverity: "low",
    cweIds: ["CWE-347"],
    summary: "VULN-010: TLS 1.3 CertificateVerify Scheme Check Only in C, Not Kotoba",
    vulnerableVersionRange: "main branch (commit 1434715 and later)",
    createdAt: "2026-08-26T05:52:01Z",
    updatedAt: "2026-10-02T00:51:04Z",
    classification: "migrated-or-fixed-upstream",
    historicalAiueosPath: "os/aiueos/kernel/tls13.c:394-395",
    migrationProof:
      "Removed from kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6); fixed in kotoba-lang/kotoba#1036 (e939efc92757c494de7a724fff9c1677a5f62c59, 2026-10-30) by moving scheme enforcement into Kotoba.",
    upstreamKotobaEvidence: {
      files: [
        "lib/kotoba.aiueos/os/aiueos/kotoba/tls13-verify.kotoba",
        "lib/kotoba.aiueos/os/aiueos/kernel/tls13.c",
        "lib/kotoba.aiueos/os/aiueos/contracts/ecdsa-p256-sha256-verify-v1.edn",
      ],
      lines: "tls13-verify.kotoba:56,60-61; tls13.c:372-382; ecdsa-p256-sha256-verify-v1.edn:9-11",
      observed:
        "kotoba_aiueos_tls13_certverify enforces (if (not= scheme 1027) r ...) (1027 == 0x0403 == ecdsa_secp256r1_sha256) in Kotoba before DER parsing or transcript hashing. tls13.c:372-382 no longer checks scheme in C and rejects whenever !(r & 1). Minor doc follow-up: ecdsa-p256-sha256-verify-v1.edn:9-11 retains stale prose citing C enforcement, and ecdsa-p256.kotoba remains a raw r||s verifier.",
      relatedPrs: ["kotoba-lang/kotoba#904", "kotoba-lang/kotoba#1036"],
    },
    remediationSpec:
      "Optional doc hygiene upstream: update stale comment in lib/kotoba.aiueos/os/aiueos/contracts/ecdsa-p256-sha256-verify-v1.edn:9-11 to reflect Kotoba-side enforcement in tls13-verify.kotoba:60-61.",
    recommendedGhsaAction: {
      recommendedState: "close-superseded-resolved-upstream",
      proposalOnly: true,
      requiresOwner: true,
      rationale:
        "Scheme enforcement moved from C into Kotoba via kotoba-lang/kotoba#1036 (e939efc92757c494de7a724fff9c1677a5f62c59). Recommend closing as resolved upstream under owner approval (do not mutate externally without owner gate).",
    },
  },
];

export function computeCounts(advisories: readonly GhsaAuditEntry[]): GhsaTriageCounts {
  const counts: GhsaTriageCounts = {
    total: advisories.length,
    fixedInAiueos: 0,
    stillLiveInAiueos: 0,
    migratedOrFixedUpstream: 0,
    stillLiveUpstreamKotoba: 0,
    bySeverity: {
      high: 0,
      medium: 0,
      low: 0,
    },
  };
  for (const a of advisories) {
    if (a.classification === "fixed-in-aiueos") counts.fixedInAiueos++;
    else if (a.classification === "still-live-in-aiueos") counts.stillLiveInAiueos++;
    else if (a.classification === "migrated-or-fixed-upstream") counts.migratedOrFixedUpstream++;
    else if (a.classification === "still-live-upstream-kotoba") counts.stillLiveUpstreamKotoba++;

    if (a.ghsaSeverity === "high") counts.bySeverity.high++;
    else if (a.ghsaSeverity === "medium") counts.bySeverity.medium++;
    else if (a.ghsaSeverity === "low") counts.bySeverity.low++;
  }
  return counts;
}

export function buildGhsaTriageReceipt(repoRoot: string): GhsaTriageReceipt {
  const legacyPathCheck = checkAiueosLegacyPathsAbsent(repoRoot);
  if (!legacyPathCheck.allAbsent) {
    throw new GhsaTriageError(
      "ERR_LEGACY_AIUEOS_PATH_PRESENT",
      `Unexpected legacy vulnerable path(s) present in aiueos shell repo: ${legacyPathCheck.presentPaths.join(", ")}`,
    );
  }
  const advisories = CANONICAL_ADVISORIES.map((entry) => structuredClone(entry));
  const payload: GhsaTriageUnsignedPayload = {
    schema: AIUEOS_GHSA_TRIAGE_SCHEMA,
    receiptCidType: AIUEOS_GHSA_TRIAGE_CID_TYPE,
    auditedAt: "2026-12-29",
    scope: "codex:KOTOBA-1045",
    itemRef: "item:1652",
    repositories: {
      aiueos: {
        repo: "kotoba-lang/aiueos",
        mainSha: AIUEOS_MAIN_SHA,
        shellSplitPr: "kotoba-lang/aiueos#536",
        shellSplitCommit: SHELL_SPLIT_COMMIT,
        securityAdvisoriesDirPresent: existsSync(resolve(repoRoot, "security/advisories")),
        movedFilesNote:
          "All 1,857 os/aiueos/* component files including SECURITY.md and security-adoption.edn moved out of kotoba-lang/aiueos in #536 (c5076220dda9b4d518fc36119b58e907307af3e6).",
      },
      kotoba: {
        repo: "kotoba-lang/kotoba",
        mainSha: KOTOBA_MAIN_SHA,
        libraryImportPr: "kotoba-lang/kotoba#904",
        libraryImportCommit: KOTOBA_IMPORT_COMMIT,
        auditedReadOnly: true,
      },
    },
    legacyPathCheck,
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
    counts: computeCounts(advisories),
    historicalSecurityRecords: {
      aiueosPrs: [
        "kotoba-lang/aiueos#536 (shell split)",
        "kotoba-lang/aiueos#531 (SIZE flavour ECDSA budget lock)",
        "kotoba-lang/aiueos#485 (DHCP suite link fix)",
        "kotoba-lang/aiueos#479 (F4 DHCP lease VM receipt)",
        "kotoba-lang/aiueos#431 (A-02 escape-oriented pentest plan)",
      ],
      aiueosIssues: [
        "kotoba-lang/aiueos#16 [closed] (key lifecycle and signer revocation)",
        "kotoba-lang/aiueos#17 [closed] (deployment profiles TCB/side-channel non-claims)",
        "kotoba-lang/aiueos#18 [closed] (monitoring and IR drills)",
        "kotoba-lang/aiueos#266 [closed] (security adoption version 3)",
        "kotoba-lang/aiueos#320 [open] (historical TCB/security-adoption drift)",
        "kotoba-lang/aiueos#374 [closed] (shared security source inventory)",
      ],
      kotobaPrs: [
        "kotoba-lang/kotoba#904",
        "kotoba-lang/kotoba#1026",
        "kotoba-lang/kotoba#1033",
        "kotoba-lang/kotoba#1036",
        "kotoba-lang/kotoba#1039",
        "kotoba-lang/kotoba#1042",
        "kotoba-lang/kotoba#1058",
        "kotoba-lang/kotoba#1063",
        "kotoba-lang/kotoba#1065",
        "kotoba-lang/kotoba#1076",
        "kotoba-lang/kotoba#1114",
        "kotoba-lang/kotoba#1120",
        "kotoba-lang/kotoba#1151",
      ],
      note: "Zero commits or PRs were opened on kotoba-lang/kotoba or kotoba-lang/amu during this audit; kotoba-lang/kotoba was inspected read-only at d3ce9ee6795c7ebe57bf6f52d143acfd1d383b49.",
    },
    advisories,
  };

  assertNoSecretMaterialInReceipt(payload);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(payload as unknown as DagCborValue);
  const receipt: GhsaTriageReceipt = {
    ...payload,
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
  assertNoSecretMaterialInReceipt(receipt);
  return receipt;
}

export function verifyGhsaTriageReceipt(receipt: unknown, repoRoot: string): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  counts: GhsaTriageCounts;
  legacyAllAbsent: boolean;
} {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new GhsaTriageError("ERR_INVALID_RECEIPT", "Receipt must be a non-null JSON object.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  const r = receipt as Record<string, unknown>;
  if (r.schema !== AIUEOS_GHSA_TRIAGE_SCHEMA) {
    throw new GhsaTriageError("ERR_BAD_SCHEMA", `Expected schema ${AIUEOS_GHSA_TRIAGE_SCHEMA}.`);
  }
  if (r.receiptCidType !== AIUEOS_GHSA_TRIAGE_CID_TYPE) {
    throw new GhsaTriageError(
      "ERR_BAD_CID_TYPE",
      `Expected receiptCidType ${AIUEOS_GHSA_TRIAGE_CID_TYPE}.`,
    );
  }
  if (typeof r.receiptCid !== "string" || !/^bafyrei[a-z2-7]{52}$/.test(r.receiptCid)) {
    throw new GhsaTriageError("ERR_BAD_CID", "receiptCid must be a valid DAG-CBOR CIDv1.");
  }
  if (typeof r.dagCborSha256 !== "string" || !/^[0-9a-f]{64}$/.test(r.dagCborSha256)) {
    throw new GhsaTriageError("ERR_BAD_DIGEST", "dagCborSha256 must be 64 lowercase hex chars.");
  }
  if (typeof r.dagCborByteLength !== "number" || !Number.isInteger(r.dagCborByteLength) || r.dagCborByteLength <= 0) {
    throw new GhsaTriageError("ERR_BAD_LENGTH", "dagCborByteLength must be a positive integer.");
  }

  // Recompute CIDv1 over unsigned payload
  const { receiptCid, dagCborSha256, dagCborByteLength, ...unsignedPayload } = r;
  const computed = computeDagCborCidV1(unsignedPayload as unknown as DagCborValue);
  if (computed.cid !== receiptCid || computed.sha256Hex !== dagCborSha256 || computed.cborBytes.byteLength !== dagCborByteLength) {
    throw new GhsaTriageError(
      "ERR_CID_MISMATCH",
      `Digest mismatch: expected ${computed.cid} (${computed.sha256Hex}, ${computed.cborBytes.byteLength}B), got ${String(receiptCid)} (${String(dagCborSha256)}, ${String(dagCborByteLength)}B).`,
    );
  }

  // Verify governance bounds (fail-closed)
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
    throw new GhsaTriageError(
      "ERR_GOVERNANCE_VIOLATION",
      "Governance or KOTOBA-296 anti-inflation invariants violated.",
    );
  }

  // Verify live repo legacy paths remain absent
  const liveLegacy = checkAiueosLegacyPathsAbsent(repoRoot);
  if (!liveLegacy.allAbsent) {
    throw new GhsaTriageError(
      "ERR_LEGACY_AIUEOS_PATH_PRESENT",
      `Legacy vulnerable path(s) exist in repoRoot: ${liveLegacy.presentPaths.join(", ")}`,
    );
  }

  // Verify exact 10 GHSAs with zero missing/duplicates and proposal-only actions
  const advisories = r.advisories;
  if (!Array.isArray(advisories)) {
    throw new GhsaTriageError("ERR_BAD_ADVISORIES", "advisories must be an array.");
  }
  const seen = new Set<string>();
  const expectedSet = new Set<string>(EXPECTED_GHSA_IDS);
  for (const item of advisories) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new GhsaTriageError("ERR_BAD_ADVISORY_ENTRY", "Advisory entry must be an object.");
    }
    const entry = item as Record<string, unknown>;
    const id = entry.ghsaId;
    if (typeof id !== "string" || !expectedSet.has(id)) {
      throw new GhsaTriageError("ERR_UNEXPECTED_GHSA", `Unexpected ghsaId: ${String(id)}`);
    }
    if (seen.has(id)) {
      throw new GhsaTriageError("ERR_DUPLICATE_GHSA", `Duplicate ghsaId: ${id}`);
    }
    seen.add(id);
    const action = entry.recommendedGhsaAction as Record<string, unknown> | undefined;
    if (!action || action.proposalOnly !== true || action.requiresOwner !== true) {
      throw new GhsaTriageError(
        "ERR_ACTION_NOT_PROPOSAL_ONLY",
        `Advisory ${id} recommendedGhsaAction must be proposalOnly=true and requiresOwner=true.`,
      );
    }
  }
  for (const expected of EXPECTED_GHSA_IDS) {
    if (!seen.has(expected)) {
      throw new GhsaTriageError("ERR_MISSING_GHSA", `Missing expected ghsaId: ${expected}`);
    }
  }

  // Verify tallies match advisories
  const computedCounts = computeCounts(advisories as GhsaAuditEntry[]);
  const recordedCounts = r.counts as GhsaTriageCounts | undefined;
  if (
    !recordedCounts ||
    recordedCounts.total !== computedCounts.total ||
    recordedCounts.fixedInAiueos !== computedCounts.fixedInAiueos ||
    recordedCounts.stillLiveInAiueos !== computedCounts.stillLiveInAiueos ||
    recordedCounts.migratedOrFixedUpstream !== computedCounts.migratedOrFixedUpstream ||
    recordedCounts.stillLiveUpstreamKotoba !== computedCounts.stillLiveUpstreamKotoba ||
    recordedCounts.bySeverity?.high !== computedCounts.bySeverity.high ||
    recordedCounts.bySeverity?.medium !== computedCounts.bySeverity.medium ||
    recordedCounts.bySeverity?.low !== computedCounts.bySeverity.low
  ) {
    throw new GhsaTriageError("ERR_COUNT_MISMATCH", "Recorded counts do not match advisories.");
  }

  return {
    verified: true,
    receiptCid: String(receiptCid),
    dagCborSha256: String(dagCborSha256),
    counts: computedCounts,
    legacyAllAbsent: liveLegacy.allAbsent,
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
    throw new GhsaTriageError("ERR_INVALID_ARGS", "Specify exactly one of --dry-run, --write <path>, or --verify <path>.");
  }

  if (values["dry-run"]) {
    const receipt = buildGhsaTriageReceipt(repoRoot);
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    return;
  }

  if (values.write !== undefined) {
    const outPath = resolve(repoRoot, values.write || DEFAULT_GHSA_TRIAGE_EVIDENCE_REL);
    const receipt = buildGhsaTriageReceipt(repoRoot);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    process.stdout.write(
      `${JSON.stringify({ written: outPath, receiptCid: receipt.receiptCid, dagCborSha256: receipt.dagCborSha256, dagCborByteLength: receipt.dagCborByteLength, counts: receipt.counts }, null, 2)}\n`,
    );
    return;
  }

  const verifyPath = resolve(repoRoot, values.verify!);
  const parsed = JSON.parse(readFileSync(verifyPath, "utf8")) as unknown;
  const result = verifyGhsaTriageReceipt(parsed, repoRoot);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}

if (import.meta.main) {
  main();
}
