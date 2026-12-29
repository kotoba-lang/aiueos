import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

// ---------------------------------------------------------------------------
// Constants & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const OAC_SCHEMA_VERSION = "kotoba/oac/v1" as const;
export const SONZAI_VERSION = "kotoba.sonzai/v1" as const;
export const SONZAI_CONTRACT_SCHEMA = "aiueos.sonzai-7735hs-contract.v1" as const;

export const ONTOLOGY_7735HS_REL_PATH = "ontology/aiueos-7735hs-sonzai.kotoba" as const;
export const ONTOLOGY_AOSP_COMPAT_REL_PATH = "ontology/aiueos-aosp-compat-sonzai.kotoba" as const;

export const GENERATED_TARGET_PATHS = {
  profileJson: "distributions/7735hs-lineageos24/profile.json",
  hardwareJson: "distributions/7735hs-lineageos24/hardware-7735hs.json",
  contractTs: "tools/generated/sonzai-7735hs-contract.mts",
  architectureMd: "docs/sonzai-aiueos-architecture.generated.md",
  generatedTestTs: "tools/generated/sonzai-oac-driven.test.mts",
} as const;

const ADMITTED_DECLARATION_HEADS = new Set<string>([
  "datatype",
  "interface",
  "class",
  "property",
  "relation",
  "qualification-state",
  "forbidden-claim",
  "claim",
  "instance",
  "invariant",
  "action",
  "ruleset",
  "projection",
  "spec-document",
  "spec-section",
  "decision-record",
  "non-goal",
  "migration-phase",
]);

const REFUSED_SINGLE_CHARS = new Set<string>(["'", "`", "~", "@", "^", "\\", ","]);
const VALID_EVIDENCE_LEVEL_SET = new Set<string>([
  "design",
  "qemu",
  "crypto-sim",
  "cuttlefish-oracle",
  "protocol-verifier",
  "headless-protocol-contract",
  "cuttlefish",
  "kvm",
]);
const VALID_SURFACE_CATEGORIES = new Set<string>([
  "implementedInOracleOrQemu",
  "remainingPreHardwareEngineeringGap",
  "requiresPhysical7735hsOrThirdPartyReadback",
]);
const EXPECTED_YELLOW_CARP_PATHS = [
  "amdgpu/yellow_carp_asd.bin",
  "amdgpu/yellow_carp_ce.bin",
  "amdgpu/yellow_carp_dmcub.bin",
  "amdgpu/yellow_carp_me.bin",
  "amdgpu/yellow_carp_mec.bin",
  "amdgpu/yellow_carp_mec2.bin",
  "amdgpu/yellow_carp_pfp.bin",
  "amdgpu/yellow_carp_rlc.bin",
  "amdgpu/yellow_carp_sdma.bin",
  "amdgpu/yellow_carp_ta.bin",
  "amdgpu/yellow_carp_toc.bin",
  "amdgpu/yellow_carp_vcn.bin",
] as const;
const EXPECTED_SECURE_BOOT_KEYS = ["PK-v1", "KEK-v1", "db-v1", "db-v2"] as const;
const EXPECTED_NIC_DRIVERS = ["r8169", "e1000e", "igc"] as const;
const EXPECTED_DISK_BYTES = 256_060_514_304;
const EXPECTED_GATE_LETTERS = ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K"] as const;
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;
const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

/** Fail-closed error raised by the Sonzai OaC parser, validator, or codegen driver. */
export class SonzaiCodegenError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "SonzaiCodegenError";
    this.code = code;
    this.details = details;
  }
}

// ---------------------------------------------------------------------------
// Pure S-Form AST & IPLD Data Model Types
// ---------------------------------------------------------------------------

export type PureForm =
  | null
  | boolean
  | bigint
  | string
  | { kind: "f64"; value: number }
  | { kind: "sym"; value: string }
  | { kind: "kw"; value: string }
  | { kind: "list"; items: PureForm[] }
  | { kind: "vec"; items: PureForm[] }
  | { kind: "set"; items: PureForm[] }
  | { kind: "map"; entries: Array<[PureForm, PureForm]> };

export type IpldNode =
  | null
  | boolean
  | bigint
  | string
  | Uint8Array
  | { "/": string }
  | IpldNode[]
  | { [key: string]: IpldNode };

// ---------------------------------------------------------------------------
// L0 Pure Kotoba S-Form Lexical Guard & Parser (lang/pure-form.ipldsch)
// ---------------------------------------------------------------------------

type TokenKind =
  | "lparen"
  | "rparen"
  | "lbrack"
  | "rbrack"
  | "lbrace"
  | "rbrace"
  | "set_open"
  | "string"
  | "atom";

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
}

function unescapeStringLiteral(rawContent: string, line: number): string {
  let out = "";
  for (let i = 0; i < rawContent.length; i++) {
    const ch = rawContent[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    i++;
    if (i >= rawContent.length) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `Line ${line}: dangling escape inside string literal.`,
      );
    }
    const esc = rawContent[i];
    switch (esc) {
      case '"':
        out += '"';
        break;
      case "\\":
        out += "\\";
        break;
      case "n":
        out += "\n";
        break;
      case "r":
        out += "\r";
        break;
      case "t":
        out += "\t";
        break;
      case "b":
        out += "\b";
        break;
      case "f":
        out += "\f";
        break;
      case "u": {
        const hex = rawContent.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new SonzaiCodegenError(
            "ERR_OAC_NON_PURE_FORM_SYNTAX",
            `Line ${line}: invalid \\u escape sequence in string literal.`,
          );
        }
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 4;
        break;
      }
      default:
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `Line ${line}: unsupported string escape '\\${esc}'.`,
        );
    }
  }
  return out;
}

function tokenizePureKotobaSource(source: string, sourceLabel: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    if (ch === "\n") {
      line++;
      i++;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      continue;
    }
    if (ch === ";") {
      while (i < n && source[i] !== "\n") i++;
      continue;
    }
    if (REFUSED_SINGLE_CHARS.has(ch)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${line}: refused pure-form token '${ch}' outside string/comment.`,
      );
    }
    if (ch === "#") {
      if (i + 1 < n && source[i + 1] === "{") {
        tokens.push({ kind: "set_open", value: "#{", line });
        i += 2;
        continue;
      }
      const next = i + 1 < n ? source[i + 1] : "<EOF>";
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${line}: refused '#${next}' macro/tag syntax; only '#{' sets are admitted.`,
      );
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", value: "(", line });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", value: ")", line });
      i++;
      continue;
    }
    if (ch === "[") {
      tokens.push({ kind: "lbrack", value: "[", line });
      i++;
      continue;
    }
    if (ch === "]") {
      tokens.push({ kind: "rbrack", value: "]", line });
      i++;
      continue;
    }
    if (ch === "{") {
      tokens.push({ kind: "lbrace", value: "{", line });
      i++;
      continue;
    }
    if (ch === "}") {
      tokens.push({ kind: "rbrace", value: "}", line });
      i++;
      continue;
    }
    if (ch === '"') {
      const startLine = line;
      let j = i + 1;
      let raw = "";
      let closed = false;
      while (j < n) {
        const sc = source[j];
        if (sc === "\n") line++;
        if (sc === "\\") {
          if (j + 1 >= n) break;
          raw += sc + source[j + 1];
          if (source[j + 1] === "\n") line++;
          j += 2;
          continue;
        }
        if (sc === '"') {
          closed = true;
          j++;
          break;
        }
        raw += sc;
        j++;
      }
      if (!closed) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${startLine}: unterminated string literal.`,
        );
      }
      tokens.push({ kind: "string", value: unescapeStringLiteral(raw, startLine), line: startLine });
      i = j;
      continue;
    }

    const startLine = line;
    let j = i;
    while (j < n) {
      const ac = source[j];
      if (
        ac === " " ||
        ac === "\t" ||
        ac === "\r" ||
        ac === "\n" ||
        ac === ";" ||
        ac === "(" ||
        ac === ")" ||
        ac === "[" ||
        ac === "]" ||
        ac === "{" ||
        ac === "}" ||
        ac === '"'
      ) {
        break;
      }
      if (REFUSED_SINGLE_CHARS.has(ac) || ac === "#") {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${startLine}: refused token '${ac}' inside atom.`,
        );
      }
      j++;
    }
    tokens.push({ kind: "atom", value: source.slice(i, j), line: startLine });
    i = j;
  }

  return tokens;
}

function parseAtomToken(raw: string, line: number, sourceLabel: string): PureForm {
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw === "nil") return null;

  if (/^-?(?:0|[1-9][0-9]*)$/.test(raw)) {
    const bi = BigInt(raw);
    if (bi < I64_MIN || bi > I64_MAX) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${line}: integer '${raw}' exceeds signed 64-bit i64 range.`,
      );
    }
    return bi;
  }

  if (/^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?$/.test(raw)) {
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${line}: non-finite decimal float '${raw}'.`,
      );
    }
    return { kind: "f64", value: num };
  }

  if (raw.startsWith(":")) {
    const kwBody = raw.slice(1);
    if (!/^(?:[a-z][a-z0-9._-]*\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/.test(kwBody)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${line}: invalid pure-form keyword '${raw}'.`,
      );
    }
    return { kind: "kw", value: kwBody };
  }

  // Reject host interop forms (.method, Class., .., UpperClass/method, new, defmacro, eval)
  if (
    raw.startsWith(".") ||
    raw.endsWith(".") ||
    raw.includes("..") ||
    raw === "new" ||
    raw === "defmacro" ||
    raw === "eval" ||
    /^[A-Z][A-Za-z0-9_]*\//.test(raw) ||
    !/^(?:[a-z][a-z0-9._-]*\/)?[a-z_+\-*?!<>=][a-z0-9._\-+*?!<>=]*$/.test(raw)
  ) {
    throw new SonzaiCodegenError(
      "ERR_OAC_NON_PURE_FORM_SYNTAX",
      `${sourceLabel}:${line}: refused symbol or host interop syntax '${raw}'.`,
    );
  }

  return { kind: "sym", value: raw };
}

/** Parses pure Kotoba S-form source text under L0 pure-form lexical and IPLD shape rules. */
export function parsePureKotobaSource(source: string, sourceLabel = "<memory>"): PureForm[] {
  const tokens = tokenizePureKotobaSource(source, sourceLabel);
  let pos = 0;

  function parseForm(isTopLevel: boolean): PureForm {
    if (pos >= tokens.length) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}: unexpected end of input while parsing form.`,
      );
    }
    const tok = tokens[pos++];
    let form: PureForm;
    if (tok.kind === "string") {
      form = tok.value;
    } else if (tok.kind === "atom") {
      form = parseAtomToken(tok.value, tok.line, sourceLabel);
    } else if (tok.kind === "lparen") {
      const items: PureForm[] = [];
      while (pos < tokens.length && tokens[pos].kind !== "rparen") {
        items.push(parseForm(false));
      }
      if (pos >= tokens.length) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${tok.line}: unclosed '(' list.`,
        );
      }
      pos++;
      form = { kind: "list", items };
    } else if (tok.kind === "lbrack") {
      const items: PureForm[] = [];
      while (pos < tokens.length && tokens[pos].kind !== "rbrack") {
        items.push(parseForm(false));
      }
      if (pos >= tokens.length) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${tok.line}: unclosed '[' vector.`,
        );
      }
      pos++;
      form = { kind: "vec", items };
    } else if (tok.kind === "set_open") {
      const items: PureForm[] = [];
      while (pos < tokens.length && tokens[pos].kind !== "rbrace") {
        items.push(parseForm(false));
      }
      if (pos >= tokens.length) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${tok.line}: unclosed '#{' set.`,
        );
      }
      pos++;
      form = { kind: "set", items };
    } else if (tok.kind === "lbrace") {
      const entries: Array<[PureForm, PureForm]> = [];
      while (pos < tokens.length && tokens[pos].kind !== "rbrace") {
        const key = parseForm(false);
        if (pos >= tokens.length || tokens[pos].kind === "rbrace") {
          throw new SonzaiCodegenError(
            "ERR_OAC_NON_PURE_FORM_SYNTAX",
            `${sourceLabel}:${tok.line}: map literal must have an even number of key/value forms.`,
          );
        }
        const val = parseForm(false);
        entries.push([key, val]);
      }
      if (pos >= tokens.length) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          `${sourceLabel}:${tok.line}: unclosed '{' map.`,
        );
      }
      pos++;
      form = { kind: "map", entries };
    } else {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${tok.line}: unexpected closing delimiter '${tok.value}'.`,
      );
    }

    if (isTopLevel && form === null) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        `${sourceLabel}:${tok.line}: bare nil is forbidden as a top-level Form per pure-form.ipldsch.`,
      );
    }
    return form;
  }

  const forms: PureForm[] = [];
  while (pos < tokens.length) {
    forms.push(parseForm(true));
  }
  return forms;
}

// ---------------------------------------------------------------------------
// Strict IPLD DAG-CBOR Encoder & :cid/ontology CIDv1 Calculator
// ---------------------------------------------------------------------------

function encodeBase32LowerNoPad(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function decodeBase32LowerNoPad(str: string): Uint8Array {
  if (!/^b[a-z2-7]{50,}$/.test(str)) {
    throw new SonzaiCodegenError(
      "ERR_OAC_INVALID_CID",
      `Invalid CIDv1 lowercase base32 string: '${str}'.`,
    );
  }
  const body = str.slice(1);
  const out: number[] = [];
  let bits = 0;
  let acc = 0;
  for (let i = 0; i < body.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(body[i]);
    if (idx < 0) {
      throw new SonzaiCodegenError("ERR_OAC_INVALID_CID", `Bad base32 character in CID '${str}'.`);
    }
    acc = (acc << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  return Uint8Array.from(out);
}

function encodeCborUintHeader(majorType: number, value: bigint): Uint8Array {
  const mt = majorType << 5;
  if (value < 24n) return Uint8Array.of(mt | Number(value));
  if (value <= 0xffn) return Uint8Array.of(mt | 24, Number(value));
  if (value <= 0xffffn) {
    return Uint8Array.of(mt | 25, Number((value >> 8n) & 0xffn), Number(value & 0xffn));
  }
  if (value <= 0xffffffffn) {
    return Uint8Array.of(
      mt | 26,
      Number((value >> 24n) & 0xffn),
      Number((value >> 16n) & 0xffn),
      Number((value >> 8n) & 0xffn),
      Number(value & 0xffn),
    );
  }
  const out = new Uint8Array(9);
  out[0] = mt | 27;
  for (let i = 0; i < 8; i++) {
    out[8 - i] = Number((value >> BigInt(i * 8)) & 0xffn);
  }
  return out;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const min = Math.min(a.length, b.length);
  for (let i = 0; i < min; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function isIpldLinkNode(v: IpldNode): v is { "/": string } {
  return (
    v !== null &&
    typeof v === "object" &&
    !(v instanceof Uint8Array) &&
    !Array.isArray(v) &&
    Object.keys(v).length === 1 &&
    typeof (v as { "/"?: unknown })["/"] === "string"
  );
}

/** Encodes an IPLD Data Model value as strict RFC 8949 / IPLD DAG-CBOR bytes. */
export function encodeIpldDagCbor(value: IpldNode): Uint8Array {
  if (value === null) return Uint8Array.of(0xf6);
  if (typeof value === "boolean") return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (typeof value === "bigint") {
    return value >= 0n ? encodeCborUintHeader(0, value) : encodeCborUintHeader(1, -1n - value);
  }
  if (typeof value === "string") {
    const utf8 = Buffer.from(value, "utf8");
    return concatBytes([encodeCborUintHeader(3, BigInt(utf8.length)), utf8]);
  }
  if (value instanceof Uint8Array) {
    return concatBytes([encodeCborUintHeader(2, BigInt(value.length)), value]);
  }
  if (isIpldLinkNode(value)) {
    const cidBytes = decodeBase32LowerNoPad(value["/"]);
    const tagged = new Uint8Array(1 + cidBytes.length);
    tagged[0] = 0x00;
    tagged.set(cidBytes, 1);
    return concatBytes([
      Uint8Array.of(0xd8, 42),
      encodeCborUintHeader(2, BigInt(tagged.length)),
      tagged,
    ]);
  }
  if (Array.isArray(value)) {
    const parts: Uint8Array[] = [encodeCborUintHeader(4, BigInt(value.length))];
    for (const item of value) parts.push(encodeIpldDagCbor(item));
    return concatBytes(parts);
  }
  const keys = Object.keys(value);
  const encodedEntries = keys.map((k) => ({
    keyBytes: encodeIpldDagCbor(k),
    valBytes: encodeIpldDagCbor(value[k]),
  }));
  encodedEntries.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));
  const parts: Uint8Array[] = [encodeCborUintHeader(5, BigInt(encodedEntries.length))];
  for (const e of encodedEntries) parts.push(e.keyBytes, e.valBytes);
  return concatBytes(parts);
}

/** Lowers a pure-form AST node to its exact lang/pure-form.ipldsch IPLD representation. */
export function lowerPureFormToIpld(form: PureForm): IpldNode {
  if (form === null || typeof form === "boolean" || typeof form === "bigint" || typeof form === "string") {
    return form;
  }
  if (form.kind === "f64") {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setFloat64(0, form.value, false);
    return { f64: bytes };
  }
  if (form.kind === "sym") return { sym: form.value };
  if (form.kind === "kw") return { kw: form.value };
  if (form.kind === "list") {
    if (
      form.items.length === 2 &&
      typeof form.items[0] === "object" &&
      form.items[0] !== null &&
      "kind" in form.items[0] &&
      form.items[0].kind === "sym" &&
      form.items[0].value === "ref" &&
      typeof form.items[1] === "string"
    ) {
      decodeBase32LowerNoPad(form.items[1]);
      return { "/": form.items[1] };
    }
    return form.items.map(lowerPureFormToIpld);
  }
  if (form.kind === "vec") {
    return { vec: form.items.map(lowerPureFormToIpld) };
  }
  if (form.kind === "set") {
    const encoded = form.items.map((el) => {
      const ipld = lowerPureFormToIpld(el);
      return { bytes: encodeIpldDagCbor(ipld), ipld };
    });
    encoded.sort((a, b) => compareBytes(a.bytes, b.bytes));
    for (let i = 1; i < encoded.length; i++) {
      if (compareBytes(encoded[i - 1].bytes, encoded[i].bytes) === 0) {
        throw new SonzaiCodegenError(
          "ERR_OAC_NON_PURE_FORM_SYNTAX",
          "Duplicate element in pure-form #{...} set literal.",
        );
      }
    }
    return { set: encoded.map((e) => e.ipld) };
  }
  const encodedMap = form.entries.map(([k, v]) => {
    const ki = lowerPureFormToIpld(k);
    const vi = lowerPureFormToIpld(v);
    return { keyBytes: encodeIpldDagCbor(ki), entry: [ki, vi] as IpldNode[] };
  });
  encodedMap.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));
  for (let i = 1; i < encodedMap.length; i++) {
    if (compareBytes(encodedMap[i - 1].keyBytes, encodedMap[i].keyBytes) === 0) {
      throw new SonzaiCodegenError(
        "ERR_OAC_NON_PURE_FORM_SYNTAX",
        "Duplicate key in pure-form {...} map literal.",
      );
    }
  }
  return { map: encodedMap.map((e) => e.entry) };
}

/** Computes a deterministic CIDv1 (`:cid/ontology`) from a canonical pure-form module root. */
export function computeOntologyCid(rootForm: PureForm): {
  cid: string;
  cidType: ":cid/ontology";
  dagCborSha256: string;
  dagCborByteLength: number;
} {
  const cborBytes = encodeIpldDagCbor(lowerPureFormToIpld(rootForm));
  const digest = createHash("sha256").update(cborBytes).digest();
  const cidBytes = new Uint8Array(4 + digest.length);
  cidBytes[0] = 0x01;
  cidBytes[1] = 0x71;
  cidBytes[2] = 0x12;
  cidBytes[3] = 0x20;
  cidBytes.set(digest, 4);
  return {
    cid: `b${encodeBase32LowerNoPad(cidBytes)}`,
    cidType: ":cid/ontology",
    dagCborSha256: digest.toString("hex"),
    dagCborByteLength: cborBytes.length,
  };
}

// ---------------------------------------------------------------------------
// AST Inspection Helpers (Pure Data Extraction)
// ---------------------------------------------------------------------------

type ListForm = { kind: "list"; items: PureForm[] };
type MapForm = { kind: "map"; entries: Array<[PureForm, PureForm]> };

function isSym(form: PureForm | undefined, expected?: string): form is { kind: "sym"; value: string } {
  return (
    form !== null &&
    typeof form === "object" &&
    "kind" in form &&
    form.kind === "sym" &&
    (expected === undefined || form.value === expected)
  );
}

function isKw(form: PureForm | undefined, expected?: string): form is { kind: "kw"; value: string } {
  return (
    form !== null &&
    typeof form === "object" &&
    "kind" in form &&
    form.kind === "kw" &&
    (expected === undefined || form.value === expected)
  );
}

function isList(form: PureForm | undefined): form is ListForm {
  return form !== null && typeof form === "object" && "kind" in form && form.kind === "list";
}

function isMap(form: PureForm | undefined): form is MapForm {
  return form !== null && typeof form === "object" && "kind" in form && form.kind === "map";
}

function isVec(form: PureForm | undefined): form is { kind: "vec"; items: PureForm[] } {
  return form !== null && typeof form === "object" && "kind" in form && form.kind === "vec";
}

function isSet(form: PureForm | undefined): form is { kind: "set"; items: PureForm[] } {
  return form !== null && typeof form === "object" && "kind" in form && form.kind === "set";
}

function extractClauseMap(clauses: PureForm[], context: string): Map<string, PureForm> {
  const out = new Map<string, PureForm>();
  for (const clause of clauses) {
    if (!isList(clause) || clause.items.length < 2 || !isKw(clause.items[0])) {
      throw new SonzaiCodegenError(
        "ERR_OAC_INVALID_DECLARATION_SHAPE",
        `${context}: expected keyword clause list (:key value), got invalid form.`,
      );
    }
    const key = clause.items[0].value;
    if (out.has(key)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_INVALID_DECLARATION_SHAPE",
        `${context}: duplicate clause ':${key}'.`,
      );
    }
    out.set(key, clause.items.length === 2 ? clause.items[1] : { kind: "list", items: clause.items.slice(1) });
  }
  return out;
}

function extractMapEntries(form: PureForm | undefined, context: string): Map<string, PureForm> {
  if (!isMap(form)) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected map form.`);
  }
  const out = new Map<string, PureForm>();
  for (const [k, v] of form.entries) {
    if (!isKw(k)) {
      throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected keyword map key.`);
    }
    out.set(k.value, v);
  }
  return out;
}

function requireString(v: PureForm | undefined, context: string): string {
  if (typeof v !== "string") {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected string.`);
  }
  return v;
}

function requireNullableString(v: PureForm | undefined, context: string): string | null {
  if (v === null) return null;
  if (typeof v !== "string") {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected string or nil.`);
  }
  return v;
}

function requireBool(v: PureForm | undefined, context: string): boolean {
  if (typeof v !== "boolean") {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected boolean.`);
  }
  return v;
}

function requireInt(v: PureForm | undefined, context: string): number {
  if (typeof v !== "bigint") {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected integer.`);
  }
  const n = Number(v);
  if (!Number.isSafeInteger(n)) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: integer outside JS safe range.`);
  }
  return n;
}

function requireKeyword(v: PureForm | undefined, context: string): string {
  if (!isKw(v)) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected keyword.`);
  }
  return v.value;
}

function requireStringArray(v: PureForm | undefined, context: string): string[] {
  if (!isVec(v)) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: expected vector.`);
  }
  return v.items.map((el, idx) => requireString(el, `${context}[${idx}]`));
}

// ---------------------------------------------------------------------------
// Extracted Typed Sonzai Domain Model
// ---------------------------------------------------------------------------

export interface OntologyProvenanceRecord {
  moduleName: string;
  relPath: string;
  ontologyCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  schemaVersion: string;
  sonzaiVersion: string;
  asOf: string;
  issue: string;
}

export interface GpuBlobModel {
  order: number;
  path: string;
  subsystem: string;
}

export interface GptPartitionModel {
  number: number;
  name: string;
  firstLba: number;
  sectors: number;
  guid: string;
  typeGuid: string;
}

export interface CuttlefishLayerModel {
  order: number;
  surfaceId: string;
  layer: string;
  name: string;
  weightBp: number;
  otehonOracleRef: string;
}

export interface ScorecardRowModel {
  order: number;
  id: string;
  category: string;
  title: string;
  weight: number;
  required: boolean;
  requiredLevel: "device" | "release";
}

export interface DistributionProfileModel {
  schema: string;
  id: string;
  name: string;
  base: string;
  sourceRepository: string;
  core: string;
  configurationOwner: string;
  purpose: string;
  physicalAcceptanceStatus: string;
  physicalScorePct: number;
  strictHardwareVerified: boolean;
  requiresOwnerPhysicalGate: boolean;
  linear: {
    epic: string;
    p5PhysicalAcceptance: string;
    track5FrameworkLineage: string;
    track6OracleQa: string;
    verificationCharter: string;
    selfhostBoundary: string;
    handanTocScope: string;
  };
  physicalReferenceMachine: {
    hardwareSpecPath: string;
    cpu: string;
    architecture: string;
    codename: string;
    gpu: string;
    storage: string;
    uefiSecureBootKeys: string[];
    physicalAcceptanceStatus: string;
    physicalScorePct: number;
  };
  otehonOracle: {
    repository: string;
    lineageosVersion: string;
    androidVersion: string;
    manifestCommit: string;
    projectCount: number;
    referenceTargets: string[];
    role: string;
    runtimeFallbackAllowed: boolean;
    oracleVm: {
      vmKind: string;
      runtime: string;
      hypervisor: string;
      hostAlias: string;
      hostIp: string;
      retiredVmKinds: string[];
    };
  };
  invariants: {
    selfhostLanguage: string;
    selfhostCompiler: string;
    selfhostOnly: boolean;
    noAospRuntimeFallback: boolean;
    runtimeFallbackToLineageOs: boolean;
    noOtehonInReleaseRoute: boolean;
    noLinuxVmPremise: boolean;
    adrRefs: string[];
    verificationSeparation: {
      ruleId: string;
      unverifiedEqualsUnachieved: boolean;
      qemuNeverCountsAsPhysical: boolean;
      cuttlefishNeverCountsAsPhysical: boolean;
      requireThirdPartyReadbackForPhysicalP5: boolean;
      require512eLogicalSectors: boolean;
      harnessPath: string;
    };
  };
  cuttlefishCompatSurfaces: CuttlefishLayerModel[];
  scorecardV1: {
    schema: string;
    linearRef: string;
    verificationCharter: string;
    requiredRowCount: number;
    requiredWeightSum: number;
    rows: ScorecardRowModel[];
  };
  componentInstallation: string;
  admission: string;
  qualification: string;
}

export interface Hardware7735hsModel {
  schema: string;
  id: string;
  deviceId: string;
  confirmedPhysicalReference: boolean;
  architecture: string;
  linearRefs: string[];
  physicalAcceptanceStatus: string;
  physicalScorePct: number;
  strictHardwareVerified: boolean;
  requiresOwnerPhysicalGate: boolean;
  cpu: {
    vendor: string;
    modelName: string;
    codename: string;
    microarchitecture: string;
    isa: string;
    cores: number;
    threads: number;
    cpuid: {
      family: number;
      familyHex: string;
      model: number;
      modelHex: string;
      stepping: number;
      hypervisorBitMustBeZero: boolean;
    };
    sevSnpSupported: boolean;
    sevSnpNote: string;
  };
  identity: {
    smbiosUuid: string;
    nvmeWwids: string[];
  };
  gpu: {
    vendor: string;
    modelName: string;
    codename: string;
    architecture: string;
    computeUnits: number;
    driver: string;
    linuxFirmwareRelease: string;
    linuxFirmwareRevision: string;
    yellowCarpFirmwareBlobCount: number;
    yellowCarpFirmwareBlobs: GpuBlobModel[];
    companionMainlineBlobs: string[];
  };
  storage: {
    interface: string;
    capacityGb: number;
    diskBytes: number;
    sectorFormat: string;
    logicalSectorBytes: number;
    physicalSectorBytes: number;
    reject4Kn: boolean;
    gpt: {
      scheme: string;
      diskGuid: string;
      partitionCount: number;
      partitions: GptPartitionModel[];
    };
  };
  network: {
    ethernetDrivers: string[];
    primaryPhysicalNic: {
      vendor: string;
      driver: string;
      firmwareFamily: string;
    };
    supportedIntelNics: string[];
    qemuMimicNic: string;
  };
  firmware: {
    type: string;
    secureBoot: {
      required: boolean;
      keyHierarchy: string[];
      keyClass: string;
      certNamingPrefix: string;
    };
    display: {
      preBoot: string;
      runtime: string;
    };
  };
  qemuMimicProfile: {
    machine: string;
    firmware: string;
    storage: {
      device: string;
      logicalBlockSize: number;
      physicalBlockSize: number;
      sectorFormat: string;
    };
    nic: string;
    display: string;
    evidenceLevel: string;
    physicalScorePct: number;
    neverCountsAsPhysicalAcceptance: boolean;
  };
}

export interface Lineage24SurfaceModel {
  order: number;
  id: string;
  layer: string;
  parentSurfaceId: string;
  title: string;
  otehonOracleRef: string;
  oracleVectorFamily: string | null;
  mappedScorecardRows: string[];
  category:
    | "implementedInOracleOrQemu"
    | "remainingPreHardwareEngineeringGap"
    | "requiresPhysical7735hsOrThirdPartyReadback";
  evidenceGates: string[];
  rationale: string;
  status: string;
  physicalScorePct: number;
  strictHardwareVerified: boolean;
  requiresOwnerPhysicalGate: boolean;
}

export interface P5GateActionModel {
  actionId: string;
  effectRow: string[];
  capabilities: string[];
  modes: string[];
  receiptRequired: boolean;
  authoritySource: string;
  meaning: string;
}

export interface P5ReadinessGateModel {
  order: number;
  gate: string;
  gateKey: string;
  title: string;
  actionRef: string;
  toolPath: string;
  committedEvidencePath: string | null;
  expectedReceiptCidType: string;
  evidenceLevels: string[];
  childReceiptKeys: string[];
  negativeFailureCodes: string[];
  physicalScorePct: number;
  strictHardwareVerified: boolean;
  requiresOwnerPhysicalGate: boolean;
}

export interface AospCompatAnchorModel {
  profilePath: string;
  schema: string;
  id: string;
  otehonRepository: string;
  manifestCommit: string;
  projectCount: number;
  vmKind: string;
  allowLinuxVmPremise: boolean;
  otehonRuntimeFallback: boolean;
  otehonReleaseRoute: boolean;
  countQemuAsCts: boolean;
  unverifiedEqualsUnachieved: boolean;
  receiptCidType: string;
  oracleVectorFamilies: string[];
  allowedOracleProps: string[];
}

export interface ProjectionContractModel {
  id: string;
  target: string;
  sourceClasses: string[];
  deterministic: boolean;
  lossDeclaration: string[];
  meaning: string;
}

export interface PhysicalPreflightInventoryContractModel {
  displayName: string;
  preflightId: string;
  title: string;
  actionRef: string;
  toolPath: string;
  committedEvidencePath: string;
  expectedReceiptCidType: string;
  policyRules: string[];
  targetDeviceClass: string;
  expectedAbi: string;
  allowedChannels: string[];
  cometQHost: string;
  cometQIp: string;
  requiredInventoryFields: string[];
  failClosedStatus: string;
  zeroNvmeWrites: boolean;
  zeroOsFlashing: boolean;
  physicalScorePct: number;
  strictHardwareVerified: boolean;
  requiresOwnerPhysicalGate: boolean;
}

export interface SonzaiBundleModel {
  provenance: {
    hardwareAndProfile: OntologyProvenanceRecord;
    aospCompat: OntologyProvenanceRecord;
  };
  distributionProfile: DistributionProfileModel;
  hardwareProfile: Hardware7735hsModel;
  aospCompatAnchor: AospCompatAnchorModel;
  surfaces: Lineage24SurfaceModel[];
  gates: P5ReadinessGateModel[];
  physicalPreflightContracts: PhysicalPreflightInventoryContractModel[];
  gateActions: P5GateActionModel[];
  projections: ProjectionContractModel[];
}

// ---------------------------------------------------------------------------
// L1 Closed-Head Module Validation & Invariant Enforcement
// ---------------------------------------------------------------------------

interface ValidatedModule {
  provenance: OntologyProvenanceRecord;
  declarations: Array<{ head: string; form: ListForm }>;
}

function parseAndValidateOntologyModule(
  repoRoot: string,
  relPath: string,
): ValidatedModule {
  const fullPath = resolve(repoRoot, relPath);
  if (!existsSync(fullPath)) {
    throw new SonzaiCodegenError(
      "ERR_OAC_MISSING_ONTOLOGY",
      `Required canonical ontology file missing: ${relPath}.`,
    );
  }
  const raw = readFileSync(fullPath, "utf8");
  const forms = parsePureKotobaSource(raw, relPath);
  if (forms.length !== 1 || !isList(forms[0]) || !isSym(forms[0].items[0], "ontology")) {
    throw new SonzaiCodegenError(
      "ERR_OAC_INVALID_MODULE_HEADER",
      `${relPath}: expected single top-level (ontology <module-sym> ...) form.`,
    );
  }
  const ontForm = forms[0];
  if (ontForm.items.length < 3 || !isSym(ontForm.items[1])) {
    throw new SonzaiCodegenError(
      "ERR_OAC_INVALID_MODULE_HEADER",
      `${relPath}: missing ontology module symbol.`,
    );
  }
  const moduleName = (ontForm.items[1] as { kind: "sym"; value: string }).value;
  const headerClauses: PureForm[] = [];
  const declarations: Array<{ head: string; form: ListForm }> = [];

  for (let i = 2; i < ontForm.items.length; i++) {
    const item = ontForm.items[i];
    if (!isList(item) || item.items.length === 0) {
      throw new SonzaiCodegenError(
        "ERR_OAC_INVALID_DECLARATION_SHAPE",
        `${relPath}: module body elements must be list forms.`,
      );
    }
    const first = item.items[0];
    if (isKw(first)) {
      if (declarations.length > 0) {
        throw new SonzaiCodegenError(
          "ERR_OAC_INVALID_MODULE_HEADER",
          `${relPath}: module header clause ':${first.value}' appeared after declarations.`,
        );
      }
      headerClauses.push(item);
      continue;
    }
    if (!isSym(first)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_UNKNOWN_DECLARATION_HEAD",
        `${relPath}: declaration must start with a symbol head.`,
      );
    }
    if (!ADMITTED_DECLARATION_HEADS.has(first.value)) {
      throw new SonzaiCodegenError(
        "ERR_OAC_UNKNOWN_DECLARATION_HEAD",
        `${relPath}: declaration head '${first.value}' is outside kotoba/oac/v1 closed head set.`,
      );
    }
    declarations.push({ head: first.value, form: item });
  }

  const hdr = extractClauseMap(headerClauses, `${relPath} module header`);
  const version = requireInt(hdr.get("version"), `${relPath} :version`);
  const schemaVersion = requireString(hdr.get("schema-version"), `${relPath} :schema-version`);
  const sonzaiVersion = requireString(hdr.get("sonzai-version"), `${relPath} :sonzai-version`);
  const asOf = requireString(hdr.get("as-of"), `${relPath} :as-of`);
  const issue = requireString(hdr.get("issue"), `${relPath} :issue`);
  requireKeyword(hdr.get("status"), `${relPath} :status`);
  requireString(hdr.get("authority"), `${relPath} :authority`);
  requireString(hdr.get("iri-base"), `${relPath} :iri-base`);
  if (version !== 1 || schemaVersion !== OAC_SCHEMA_VERSION || sonzaiVersion !== SONZAI_VERSION) {
    throw new SonzaiCodegenError(
      "ERR_OAC_INVALID_MODULE_HEADER",
      `${relPath}: expected version=1, schema-version='${OAC_SCHEMA_VERSION}', sonzai-version='${SONZAI_VERSION}'.`,
    );
  }

  const cidInfo = computeOntologyCid(ontForm);
  return {
    provenance: {
      moduleName,
      relPath,
      ontologyCid: cidInfo.cid,
      dagCborSha256: cidInfo.dagCborSha256,
      dagCborByteLength: cidInfo.dagCborByteLength,
      schemaVersion,
      sonzaiVersion,
      asOf,
      issue,
    },
    declarations,
  };
}

function validateActionDeclaration(decl: ListForm, context: string): P5GateActionModel {
  if (decl.items.length < 3 || !isKw(decl.items[1])) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: invalid action form.`);
  }
  const actionId = `:${decl.items[1].value}`;
  const clauses = extractClauseMap(decl.items.slice(2), `${context}(${actionId})`);
  const effSet = clauses.get("effect-row");
  const capSet = clauses.get("capabilities");
  const modeSet = clauses.get("modes");
  if (!isSet(effSet) || !isSet(capSet) || !isSet(modeSet)) {
    throw new SonzaiCodegenError(
      "ERR_OAC_AUTHORITY_VIOLATION",
      `${actionId}: :effect-row, :capabilities, and :modes must be pure #{...} sets.`,
    );
  }
  const effectRow = effSet.items.map((x) => `:${requireKeyword(x, `${actionId} :effect-row`)}`);
  const capabilities = capSet.items.map((x) => `:${requireKeyword(x, `${actionId} :capabilities`)}`);
  const modes = modeSet.items.map((x) => requireKeyword(x, `${actionId} :modes`));
  const receiptRequired = requireBool(clauses.get("receipt-required"), `${actionId} :receipt-required`);
  const authoritySource = requireKeyword(clauses.get("authority-source"), `${actionId} :authority-source`);
  const meaning = requireString(clauses.get("meaning"), `${actionId} :meaning`);

  if (effectRow.length > 0) {
    if (capabilities.length === 0) {
      throw new SonzaiCodegenError(
        "ERR_OAC_AUTHORITY_VIOLATION",
        `${actionId}: effectful action must declare non-empty :capabilities.`,
      );
    }
    if (authoritySource !== "host-grant-intersection") {
      throw new SonzaiCodegenError(
        "ERR_OAC_AUTHORITY_VIOLATION",
        `${actionId}: effectful action must set :authority-source :host-grant-intersection.`,
      );
    }
    if (!receiptRequired) {
      throw new SonzaiCodegenError(
        "ERR_OAC_AUTHORITY_VIOLATION",
        `${actionId}: effectful action must enforce :receipt-required true.`,
      );
    }
  }
  if (modes.includes("validate-and-execute") && !modes.includes("validate-only")) {
    throw new SonzaiCodegenError(
      "ERR_OAC_AUTHORITY_VIOLATION",
      `${actionId}: :validate-and-execute requires :validate-only mode.`,
    );
  }
  return { actionId, effectRow, capabilities, modes, receiptRequired, authoritySource, meaning };
}

function validateProjectionDeclaration(decl: ListForm, context: string): ProjectionContractModel {
  if (decl.items.length < 3 || !isKw(decl.items[1])) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: invalid projection form.`);
  }
  const id = `:${decl.items[1].value}`;
  const clauses = extractClauseMap(decl.items.slice(2), `${context}(${id})`);
  const target = requireString(clauses.get("target"), `${id} :target`);
  const srcVec = clauses.get("source-classes");
  if (!isVec(srcVec) || srcVec.items.length === 0) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${id}: non-empty :source-classes required.`);
  }
  const sourceClasses = srcVec.items.map((x) => `:${requireKeyword(x, `${id} :source-classes`)}`);
  const deterministic = requireBool(clauses.get("deterministic"), `${id} :deterministic`);
  const lossDeclaration = requireStringArray(clauses.get("loss-declaration"), `${id} :loss-declaration`);
  const meaning = requireString(clauses.get("meaning"), `${id} :meaning`);
  if (!deterministic || lossDeclaration.length === 0 || lossDeclaration.some((s) => s.trim().length === 0)) {
    throw new SonzaiCodegenError(
      "ERR_OAC_INVALID_DECLARATION_SHAPE",
      `${id}: projection must be deterministic=true with non-empty :loss-declaration.`,
    );
  }
  return { id, target, sourceClasses, deterministic, lossDeclaration, meaning };
}

function parseInstanceDeclaration(decl: ListForm, context: string): {
  classKw: string;
  idKw: string;
  clauses: Map<string, PureForm>;
} {
  if (decl.items.length < 4 || !isKw(decl.items[1]) || !isKw(decl.items[2])) {
    throw new SonzaiCodegenError("ERR_OAC_INVALID_DECLARATION_SHAPE", `${context}: invalid instance form.`);
  }
  return {
    classKw: decl.items[1].value,
    idKw: decl.items[2].value,
    clauses: extractClauseMap(decl.items.slice(3), `${context}(:${decl.items[2].value})`),
  };
}

function containsRetiredLinuxToken(value: string): boolean {
  const lower = value.toLowerCase();
  return lower.includes("awai-vm-linux") || lower.includes("lima-linux") || lower.includes("linux");
}

/** Loads, L0/L1 validates, and enforces domain invariants across both canonical Sonzai ontologies. */
export function loadAndValidateSonzaiBundle(repoRoot: string): SonzaiBundleModel {
  const mod7735 = parseAndValidateOntologyModule(repoRoot, ONTOLOGY_7735HS_REL_PATH);
  const modAosp = parseAndValidateOntologyModule(repoRoot, ONTOLOGY_AOSP_COMPAT_REL_PATH);

  const projections: ProjectionContractModel[] = [];
  const gateActions: P5GateActionModel[] = [];

  let oracleClauseMap: Map<string, PureForm> | null = null;
  let profileClauseMap: Map<string, PureForm> | null = null;
  let hardwareClauseMap: Map<string, PureForm> | null = null;
  const gpuBlobs: GpuBlobModel[] = [];
  const gptPartitions: GptPartitionModel[] = [];
  const compatLayers: CuttlefishLayerModel[] = [];
  const scorecardRows: ScorecardRowModel[] = [];

  for (const decl of mod7735.declarations) {
    if (decl.head === "projection") {
      projections.push(validateProjectionDeclaration(decl.form, ONTOLOGY_7735HS_REL_PATH));
      continue;
    }
    if (decl.head === "action") {
      gateActions.push(validateActionDeclaration(decl.form, ONTOLOGY_7735HS_REL_PATH));
      continue;
    }
    if (decl.head !== "instance") continue;
    const inst = parseInstanceDeclaration(decl.form, ONTOLOGY_7735HS_REL_PATH);
    if (inst.classKw === "aiueos/OtehonOracle") oracleClauseMap = inst.clauses;
    else if (inst.classKw === "aiueos/DistributionProfile") profileClauseMap = inst.clauses;
    else if (inst.classKw === "aiueos/HardwareProfile") hardwareClauseMap = inst.clauses;
    else if (inst.classKw === "aiueos/GpuFirmwareBlob") {
      gpuBlobs.push({
        order: requireInt(inst.clauses.get("order"), `${inst.idKw} :order`),
        path: requireString(inst.clauses.get("path"), `${inst.idKw} :path`),
        subsystem: requireString(inst.clauses.get("subsystem"), `${inst.idKw} :subsystem`),
      });
    } else if (inst.classKw === "aiueos/GptPartition") {
      gptPartitions.push({
        number: requireInt(inst.clauses.get("number"), `${inst.idKw} :number`),
        name: requireString(inst.clauses.get("name"), `${inst.idKw} :name`),
        firstLba: requireInt(inst.clauses.get("first-lba"), `${inst.idKw} :first-lba`),
        sectors: requireInt(inst.clauses.get("sectors"), `${inst.idKw} :sectors`),
        guid: requireString(inst.clauses.get("guid"), `${inst.idKw} :guid`),
        typeGuid: requireString(inst.clauses.get("type-guid"), `${inst.idKw} :type-guid`),
      });
    } else if (inst.classKw === "aiueos/CuttlefishCompatLayer") {
      compatLayers.push({
        order: requireInt(inst.clauses.get("order"), `${inst.idKw} :order`),
        surfaceId: requireString(inst.clauses.get("surface-id"), `${inst.idKw} :surface-id`),
        layer: requireString(inst.clauses.get("layer"), `${inst.idKw} :layer`),
        name: requireString(inst.clauses.get("name"), `${inst.idKw} :name`),
        weightBp: requireInt(inst.clauses.get("weight-bp"), `${inst.idKw} :weight-bp`),
        otehonOracleRef: requireString(inst.clauses.get("otehon-oracle-ref"), `${inst.idKw} :otehon-oracle-ref`),
      });
    } else if (inst.classKw === "aiueos/ScorecardRow") {
      const reqLevel = requireString(inst.clauses.get("required-level"), `${inst.idKw} :required-level`);
      if (reqLevel !== "device" && reqLevel !== "release") {
        throw new SonzaiCodegenError(
          "ERR_SCORECARD_INVARIANT",
          `${inst.idKw}: invalid scorecard requiredLevel '${reqLevel}'.`,
        );
      }
      scorecardRows.push({
        order: requireInt(inst.clauses.get("order"), `${inst.idKw} :order`),
        id: requireString(inst.clauses.get("row-id"), `${inst.idKw} :row-id`),
        category: requireString(inst.clauses.get("category"), `${inst.idKw} :category`),
        title: requireString(inst.clauses.get("title"), `${inst.idKw} :title`),
        weight: requireInt(inst.clauses.get("weight"), `${inst.idKw} :weight`),
        required: requireBool(inst.clauses.get("required"), `${inst.idKw} :required`),
        requiredLevel: reqLevel,
      });
    }
  }

  let anchorClauseMap: Map<string, PureForm> | null = null;
  const surfaces: Lineage24SurfaceModel[] = [];
  const gates: P5ReadinessGateModel[] = [];
  const physicalPreflightContracts: PhysicalPreflightInventoryContractModel[] = [];

  for (const decl of modAosp.declarations) {
    if (decl.head === "projection") {
      projections.push(validateProjectionDeclaration(decl.form, ONTOLOGY_AOSP_COMPAT_REL_PATH));
      continue;
    }
    if (decl.head === "action") {
      gateActions.push(validateActionDeclaration(decl.form, ONTOLOGY_AOSP_COMPAT_REL_PATH));
      continue;
    }
    if (decl.head !== "instance") continue;
    const inst = parseInstanceDeclaration(decl.form, ONTOLOGY_AOSP_COMPAT_REL_PATH);
    if (inst.classKw === "aiueos/AospCompatProfileAnchor") {
      anchorClauseMap = inst.clauses;
    } else if (inst.classKw === "aiueos/Lineage24VerificationSurface") {
      const category = requireKeyword(inst.clauses.get("category"), `${inst.idKw} :category`);
      if (!VALID_SURFACE_CATEGORIES.has(category)) {
        throw new SonzaiCodegenError(
          "ERR_SURFACE_CATEGORY_INVARIANT",
          `${inst.idKw}: invalid conformance category '${category}'.`,
        );
      }
      surfaces.push({
        order: requireInt(inst.clauses.get("order"), `${inst.idKw} :order`),
        id: requireString(inst.clauses.get("surface-id"), `${inst.idKw} :surface-id`),
        layer: requireString(inst.clauses.get("layer"), `${inst.idKw} :layer`),
        parentSurfaceId: requireString(inst.clauses.get("parent-surface-id"), `${inst.idKw} :parent-surface-id`),
        title: requireString(inst.clauses.get("title"), `${inst.idKw} :title`),
        otehonOracleRef: requireString(inst.clauses.get("otehon-oracle-ref"), `${inst.idKw} :otehon-oracle-ref`),
        oracleVectorFamily: requireNullableString(inst.clauses.get("oracle-vector-family"), `${inst.idKw} :oracle-vector-family`),
        mappedScorecardRows: requireStringArray(inst.clauses.get("mapped-scorecard-rows"), `${inst.idKw} :mapped-scorecard-rows`),
        category: category as Lineage24SurfaceModel["category"],
        evidenceGates: requireStringArray(inst.clauses.get("evidence-gates"), `${inst.idKw} :evidence-gates`),
        rationale: requireString(inst.clauses.get("rationale"), `${inst.idKw} :rationale`),
        status: requireString(inst.clauses.get("status"), `${inst.idKw} :status`),
        physicalScorePct: requireInt(inst.clauses.get("physical-score-pct"), `${inst.idKw} :physical-score-pct`),
        strictHardwareVerified: requireBool(inst.clauses.get("strict-hardware-verified"), `${inst.idKw} :strict-hardware-verified`),
        requiresOwnerPhysicalGate: requireBool(inst.clauses.get("requires-owner-physical-gate"), `${inst.idKw} :requires-owner-physical-gate`),
      });
    } else if (inst.classKw === "aiueos/P5ReadinessGate") {
      gates.push({
        order: requireInt(inst.clauses.get("order"), `${inst.idKw} :order`),
        gate: requireString(inst.clauses.get("gate"), `${inst.idKw} :gate`),
        gateKey: requireString(inst.clauses.get("gate-key"), `${inst.idKw} :gate-key`),
        title: requireString(inst.clauses.get("title"), `${inst.idKw} :title`),
        actionRef: `:${requireKeyword(inst.clauses.get("action-ref"), `${inst.idKw} :action-ref`)}`,
        toolPath: requireString(inst.clauses.get("tool-path"), `${inst.idKw} :tool-path`),
        committedEvidencePath: requireNullableString(inst.clauses.get("committed-evidence-path"), `${inst.idKw} :committed-evidence-path`),
        expectedReceiptCidType: `:${requireKeyword(inst.clauses.get("expected-receipt-cid-type"), `${inst.idKw} :expected-receipt-cid-type`)}`,
        evidenceLevels: requireStringArray(inst.clauses.get("evidence-levels"), `${inst.idKw} :evidence-levels`),
        childReceiptKeys: requireStringArray(inst.clauses.get("child-receipt-keys"), `${inst.idKw} :child-receipt-keys`),
        negativeFailureCodes: requireStringArray(inst.clauses.get("negative-failure-codes"), `${inst.idKw} :negative-failure-codes`),
        physicalScorePct: requireInt(inst.clauses.get("physical-score-pct"), `${inst.idKw} :physical-score-pct`),
        strictHardwareVerified: requireBool(inst.clauses.get("strict-hardware-verified"), `${inst.idKw} :strict-hardware-verified`),
        requiresOwnerPhysicalGate: requireBool(inst.clauses.get("requires-owner-physical-gate"), `${inst.idKw} :requires-owner-physical-gate`),
      });
    } else if (inst.classKw === "aiueos/PhysicalPreflightInventoryContract") {
      physicalPreflightContracts.push({
        displayName: requireString(inst.clauses.get("display-name"), `${inst.idKw} :display-name`),
        preflightId: requireString(inst.clauses.get("preflight-id"), `${inst.idKw} :preflight-id`),
        title: requireString(inst.clauses.get("title"), `${inst.idKw} :title`),
        actionRef: `:${requireKeyword(inst.clauses.get("action-ref"), `${inst.idKw} :action-ref`)}`,
        toolPath: requireString(inst.clauses.get("tool-path"), `${inst.idKw} :tool-path`),
        committedEvidencePath: requireString(inst.clauses.get("committed-evidence-path"), `${inst.idKw} :committed-evidence-path`),
        expectedReceiptCidType: `:${requireKeyword(inst.clauses.get("expected-receipt-cid-type"), `${inst.idKw} :expected-receipt-cid-type`)}`,
        policyRules: requireStringArray(inst.clauses.get("policy-rules"), `${inst.idKw} :policy-rules`),
        targetDeviceClass: requireString(inst.clauses.get("target-device-class"), `${inst.idKw} :target-device-class`),
        expectedAbi: requireString(inst.clauses.get("expected-abi"), `${inst.idKw} :expected-abi`),
        allowedChannels: requireStringArray(inst.clauses.get("allowed-channels"), `${inst.idKw} :allowed-channels`),
        cometQHost: requireString(inst.clauses.get("cometq-host"), `${inst.idKw} :cometq-host`),
        cometQIp: requireString(inst.clauses.get("cometq-ip"), `${inst.idKw} :cometq-ip`),
        requiredInventoryFields: requireStringArray(inst.clauses.get("required-inventory-fields"), `${inst.idKw} :required-inventory-fields`),
        failClosedStatus: requireString(inst.clauses.get("fail-closed-status"), `${inst.idKw} :fail-closed-status`),
        zeroNvmeWrites: requireBool(inst.clauses.get("zero-nvme-writes"), `${inst.idKw} :zero-nvme-writes`),
        zeroOsFlashing: requireBool(inst.clauses.get("zero-os-flashing"), `${inst.idKw} :zero-os-flashing`),
        physicalScorePct: requireInt(inst.clauses.get("physical-score-pct"), `${inst.idKw} :physical-score-pct`),
        strictHardwareVerified: requireBool(inst.clauses.get("strict-hardware-verified"), `${inst.idKw} :strict-hardware-verified`),
        requiresOwnerPhysicalGate: requireBool(inst.clauses.get("requires-owner-physical-gate"), `${inst.idKw} :requires-owner-physical-gate`),
      });
    }
  }

  if (!oracleClauseMap || !profileClauseMap || !hardwareClauseMap || !anchorClauseMap) {
    throw new SonzaiCodegenError(
      "ERR_OAC_MISSING_REQUIRED_INSTANCE",
      "Canonical ontologies must declare OtehonOracle, DistributionProfile, HardwareProfile, and AospCompatProfileAnchor.",
    );
  }

  gpuBlobs.sort((a, b) => a.order - b.order);
  gptPartitions.sort((a, b) => a.number - b.number);
  compatLayers.sort((a, b) => a.order - b.order);
  scorecardRows.sort((a, b) => a.order - b.order);
  surfaces.sort((a, b) => a.order - b.order);
  gates.sort((a, b) => a.order - b.order);

  // Build DistributionProfileModel
  const oracleVmMap = extractMapEntries(oracleClauseMap.get("oracle-vm"), "oracle-vm");
  const linearMap = extractMapEntries(profileClauseMap.get("linear"), "profile.linear");
  const physRefMap = extractMapEntries(profileClauseMap.get("physical-reference-machine"), "profile.physical-reference-machine");
  const invMap = extractMapEntries(profileClauseMap.get("invariants"), "profile.invariants");
  const verSepMap = extractMapEntries(invMap.get("verification-separation"), "profile.verification-separation");
  const scMetaMap = extractMapEntries(profileClauseMap.get("scorecard-v1-meta"), "profile.scorecard-v1-meta");

  const distributionProfile: DistributionProfileModel = {
    schema: requireString(profileClauseMap.get("schema"), "profile :schema"),
    id: requireString(profileClauseMap.get("profile-id"), "profile :profile-id"),
    name: requireString(profileClauseMap.get("display-name"), "profile :display-name"),
    base: requireString(profileClauseMap.get("base"), "profile :base"),
    sourceRepository: requireString(profileClauseMap.get("source-repository"), "profile :source-repository"),
    core: requireString(profileClauseMap.get("core"), "profile :core"),
    configurationOwner: requireString(profileClauseMap.get("configuration-owner"), "profile :configuration-owner"),
    purpose: requireString(profileClauseMap.get("purpose"), "profile :purpose"),
    physicalAcceptanceStatus: requireString(profileClauseMap.get("physical-acceptance-status"), "profile :physical-acceptance-status"),
    physicalScorePct: requireInt(profileClauseMap.get("physical-score-pct"), "profile :physical-score-pct"),
    strictHardwareVerified: requireBool(profileClauseMap.get("strict-hardware-verified"), "profile :strict-hardware-verified"),
    requiresOwnerPhysicalGate: requireBool(profileClauseMap.get("requires-owner-physical-gate"), "profile :requires-owner-physical-gate"),
    linear: {
      epic: requireString(linearMap.get("epic"), "linear :epic"),
      p5PhysicalAcceptance: requireString(linearMap.get("p5-physical-acceptance"), "linear :p5-physical-acceptance"),
      track5FrameworkLineage: requireString(linearMap.get("track-5-framework-lineage"), "linear :track-5-framework-lineage"),
      track6OracleQa: requireString(linearMap.get("track-6-oracle-qa"), "linear :track-6-oracle-qa"),
      verificationCharter: requireString(linearMap.get("verification-charter"), "linear :verification-charter"),
      selfhostBoundary: requireString(linearMap.get("selfhost-boundary"), "linear :selfhost-boundary"),
      handanTocScope: requireString(linearMap.get("handan-toc-scope"), "linear :handan-toc-scope"),
    },
    physicalReferenceMachine: {
      hardwareSpecPath: requireString(physRefMap.get("hardware-spec-path"), "physRef :hardware-spec-path"),
      cpu: requireString(physRefMap.get("cpu"), "physRef :cpu"),
      architecture: requireString(physRefMap.get("architecture"), "physRef :architecture"),
      codename: requireString(physRefMap.get("codename"), "physRef :codename"),
      gpu: requireString(physRefMap.get("gpu"), "physRef :gpu"),
      storage: requireString(physRefMap.get("storage"), "physRef :storage"),
      uefiSecureBootKeys: requireStringArray(physRefMap.get("uefi-secure-boot-keys"), "physRef :uefi-secure-boot-keys"),
      physicalAcceptanceStatus: requireString(physRefMap.get("physical-acceptance-status"), "physRef :physical-acceptance-status"),
      physicalScorePct: requireInt(physRefMap.get("physical-score-pct"), "physRef :physical-score-pct"),
    },
    otehonOracle: {
      repository: requireString(oracleClauseMap.get("repository"), "oracle :repository"),
      lineageosVersion: requireString(oracleClauseMap.get("lineageos-version"), "oracle :lineageos-version"),
      androidVersion: requireString(oracleClauseMap.get("android-version"), "oracle :android-version"),
      manifestCommit: requireString(oracleClauseMap.get("manifest-commit"), "oracle :manifest-commit"),
      projectCount: requireInt(oracleClauseMap.get("project-count"), "oracle :project-count"),
      referenceTargets: requireStringArray(oracleClauseMap.get("reference-targets"), "oracle :reference-targets"),
      role: requireString(oracleClauseMap.get("role"), "oracle :role"),
      runtimeFallbackAllowed: requireBool(oracleClauseMap.get("runtime-fallback-allowed"), "oracle :runtime-fallback-allowed"),
      oracleVm: {
        vmKind: requireString(oracleVmMap.get("vm-kind"), "oracleVm :vm-kind"),
        runtime: requireString(oracleVmMap.get("runtime"), "oracleVm :runtime"),
        hypervisor: requireString(oracleVmMap.get("hypervisor"), "oracleVm :hypervisor"),
        hostAlias: requireString(oracleVmMap.get("host-alias"), "oracleVm :host-alias"),
        hostIp: requireString(oracleVmMap.get("host-ip"), "oracleVm :host-ip"),
        retiredVmKinds: requireStringArray(oracleVmMap.get("retired-vm-kinds"), "oracleVm :retired-vm-kinds"),
      },
    },
    invariants: {
      selfhostLanguage: requireString(invMap.get("selfhost-language"), "invariants :selfhost-language"),
      selfhostCompiler: requireString(invMap.get("selfhost-compiler"), "invariants :selfhost-compiler"),
      selfhostOnly: requireBool(invMap.get("selfhost-only"), "invariants :selfhost-only"),
      noAospRuntimeFallback: requireBool(invMap.get("no-aosp-runtime-fallback"), "invariants :no-aosp-runtime-fallback"),
      runtimeFallbackToLineageOs: requireBool(invMap.get("runtime-fallback-to-lineage-os"), "invariants :runtime-fallback-to-lineage-os"),
      noOtehonInReleaseRoute: requireBool(invMap.get("no-otehon-in-release-route"), "invariants :no-otehon-in-release-route"),
      noLinuxVmPremise: requireBool(invMap.get("no-linux-vm-premise"), "invariants :no-linux-vm-premise"),
      adrRefs: requireStringArray(invMap.get("adr-refs"), "invariants :adr-refs"),
      verificationSeparation: {
        ruleId: requireString(verSepMap.get("rule-id"), "verSep :rule-id"),
        unverifiedEqualsUnachieved: requireBool(verSepMap.get("unverified-equals-unachieved"), "verSep :unverified-equals-unachieved"),
        qemuNeverCountsAsPhysical: requireBool(verSepMap.get("qemu-never-counts-as-physical"), "verSep :qemu-never-counts-as-physical"),
        cuttlefishNeverCountsAsPhysical: requireBool(verSepMap.get("cuttlefish-never-counts-as-physical"), "verSep :cuttlefish-never-counts-as-physical"),
        requireThirdPartyReadbackForPhysicalP5: requireBool(verSepMap.get("require-third-party-readback-for-physical-p5"), "verSep :require-third-party-readback-for-physical-p5"),
        require512eLogicalSectors: requireBool(verSepMap.get("require-512e-logical-sectors"), "verSep :require-512e-logical-sectors"),
        harnessPath: requireString(verSepMap.get("harness-path"), "verSep :harness-path"),
      },
    },
    cuttlefishCompatSurfaces: compatLayers,
    scorecardV1: {
      schema: requireString(scMetaMap.get("schema"), "scorecard :schema"),
      linearRef: requireString(scMetaMap.get("linear-ref"), "scorecard :linear-ref"),
      verificationCharter: requireString(scMetaMap.get("verification-charter"), "scorecard :verification-charter"),
      requiredRowCount: requireInt(scMetaMap.get("required-row-count"), "scorecard :required-row-count"),
      requiredWeightSum: requireInt(scMetaMap.get("required-weight-sum"), "scorecard :required-weight-sum"),
      rows: scorecardRows,
    },
    componentInstallation: requireString(profileClauseMap.get("component-installation"), "profile :component-installation"),
    admission: requireString(profileClauseMap.get("admission"), "profile :admission"),
    qualification: requireString(profileClauseMap.get("qualification"), "profile :qualification"),
  };

  // Build Hardware7735hsModel
  const cpuMap = extractMapEntries(hardwareClauseMap.get("cpu-spec"), "hardware.cpu-spec");
  const cpuidMap = extractMapEntries(cpuMap.get("cpuid"), "hardware.cpu.cpuid");
  const idMap = extractMapEntries(hardwareClauseMap.get("identity-spec"), "hardware.identity-spec");
  const gpuMap = extractMapEntries(hardwareClauseMap.get("gpu-spec"), "hardware.gpu-spec");
  const storMap = extractMapEntries(hardwareClauseMap.get("storage-spec"), "hardware.storage-spec");
  const netMap = extractMapEntries(hardwareClauseMap.get("network-spec"), "hardware.network-spec");
  const priNicMap = extractMapEntries(netMap.get("primary-physical-nic"), "hardware.network.primary-physical-nic");
  const fwMap = extractMapEntries(hardwareClauseMap.get("firmware-spec"), "hardware.firmware-spec");
  const sbMap = extractMapEntries(fwMap.get("secure-boot"), "hardware.firmware.secure-boot");
  const dispMap = extractMapEntries(fwMap.get("display"), "hardware.firmware.display");
  const qemuMap = extractMapEntries(hardwareClauseMap.get("qemu-mimic-profile"), "hardware.qemu-mimic-profile");
  const qemuStorMap = extractMapEntries(qemuMap.get("storage"), "hardware.qemu-mimic-profile.storage");

  const hardwareProfile: Hardware7735hsModel = {
    schema: requireString(hardwareClauseMap.get("schema"), "hardware :schema"),
    id: requireString(hardwareClauseMap.get("hardware-id"), "hardware :hardware-id"),
    deviceId: requireString(hardwareClauseMap.get("device-id"), "hardware :device-id"),
    confirmedPhysicalReference: requireBool(hardwareClauseMap.get("confirmed-physical-reference"), "hardware :confirmed-physical-reference"),
    architecture: requireString(hardwareClauseMap.get("architecture"), "hardware :architecture"),
    linearRefs: requireStringArray(hardwareClauseMap.get("linear-refs"), "hardware :linear-refs"),
    physicalAcceptanceStatus: requireString(hardwareClauseMap.get("physical-acceptance-status"), "hardware :physical-acceptance-status"),
    physicalScorePct: requireInt(hardwareClauseMap.get("physical-score-pct"), "hardware :physical-score-pct"),
    strictHardwareVerified: requireBool(hardwareClauseMap.get("strict-hardware-verified"), "hardware :strict-hardware-verified"),
    requiresOwnerPhysicalGate: requireBool(hardwareClauseMap.get("requires-owner-physical-gate"), "hardware :requires-owner-physical-gate"),
    cpu: {
      vendor: requireString(cpuMap.get("vendor"), "cpu :vendor"),
      modelName: requireString(cpuMap.get("model-name"), "cpu :model-name"),
      codename: requireString(cpuMap.get("codename"), "cpu :codename"),
      microarchitecture: requireString(cpuMap.get("microarchitecture"), "cpu :microarchitecture"),
      isa: requireString(cpuMap.get("isa"), "cpu :isa"),
      cores: requireInt(cpuMap.get("cores"), "cpu :cores"),
      threads: requireInt(cpuMap.get("threads"), "cpu :threads"),
      cpuid: {
        family: requireInt(cpuidMap.get("family"), "cpuid :family"),
        familyHex: requireString(cpuidMap.get("family-hex"), "cpuid :family-hex"),
        model: requireInt(cpuidMap.get("model"), "cpuid :model"),
        modelHex: requireString(cpuidMap.get("model-hex"), "cpuid :model-hex"),
        stepping: requireInt(cpuidMap.get("stepping"), "cpuid :stepping"),
        hypervisorBitMustBeZero: requireBool(cpuidMap.get("hypervisor-bit-must-be-zero"), "cpuid :hypervisor-bit-must-be-zero"),
      },
      sevSnpSupported: requireBool(cpuMap.get("sev-snp-supported"), "cpu :sev-snp-supported"),
      sevSnpNote: requireString(cpuMap.get("sev-snp-note"), "cpu :sev-snp-note"),
    },
    identity: {
      smbiosUuid: requireString(idMap.get("smbios-uuid"), "identity :smbios-uuid"),
      nvmeWwids: requireStringArray(idMap.get("nvme-wwids"), "identity :nvme-wwids"),
    },
    gpu: {
      vendor: requireString(gpuMap.get("vendor"), "gpu :vendor"),
      modelName: requireString(gpuMap.get("model-name"), "gpu :model-name"),
      codename: requireString(gpuMap.get("codename"), "gpu :codename"),
      architecture: requireString(gpuMap.get("architecture"), "gpu :architecture"),
      computeUnits: requireInt(gpuMap.get("compute-units"), "gpu :compute-units"),
      driver: requireString(gpuMap.get("driver"), "gpu :driver"),
      linuxFirmwareRelease: requireString(gpuMap.get("linux-firmware-release"), "gpu :linux-firmware-release"),
      linuxFirmwareRevision: requireString(gpuMap.get("linux-firmware-revision"), "gpu :linux-firmware-revision"),
      yellowCarpFirmwareBlobCount: requireInt(gpuMap.get("yellow-carp-firmware-blob-count"), "gpu :yellow-carp-firmware-blob-count"),
      yellowCarpFirmwareBlobs: gpuBlobs,
      companionMainlineBlobs: requireStringArray(gpuMap.get("companion-mainline-blobs"), "gpu :companion-mainline-blobs"),
    },
    storage: {
      interface: requireString(storMap.get("interface"), "storage :interface"),
      capacityGb: requireInt(storMap.get("capacity-gb"), "storage :capacity-gb"),
      diskBytes: requireInt(storMap.get("disk-bytes"), "storage :disk-bytes"),
      sectorFormat: requireString(storMap.get("sector-format"), "storage :sector-format"),
      logicalSectorBytes: requireInt(storMap.get("logical-sector-bytes"), "storage :logical-sector-bytes"),
      physicalSectorBytes: requireInt(storMap.get("physical-sector-bytes"), "storage :physical-sector-bytes"),
      reject4Kn: requireBool(storMap.get("reject-4kn"), "storage :reject-4kn"),
      gpt: {
        scheme: requireString(storMap.get("gpt-scheme"), "storage :gpt-scheme"),
        diskGuid: requireString(storMap.get("gpt-disk-guid"), "storage :gpt-disk-guid"),
        partitionCount: requireInt(storMap.get("gpt-partition-count"), "storage :gpt-partition-count"),
        partitions: gptPartitions,
      },
    },
    network: {
      ethernetDrivers: requireStringArray(netMap.get("ethernet-drivers"), "network :ethernet-drivers"),
      primaryPhysicalNic: {
        vendor: requireString(priNicMap.get("vendor"), "primaryNic :vendor"),
        driver: requireString(priNicMap.get("driver"), "primaryNic :driver"),
        firmwareFamily: requireString(priNicMap.get("firmware-family"), "primaryNic :firmware-family"),
      },
      supportedIntelNics: requireStringArray(netMap.get("supported-intel-nics"), "network :supported-intel-nics"),
      qemuMimicNic: requireString(netMap.get("qemu-mimic-nic"), "network :qemu-mimic-nic"),
    },
    firmware: {
      type: requireString(fwMap.get("type"), "firmware :type"),
      secureBoot: {
        required: requireBool(sbMap.get("required"), "secureBoot :required"),
        keyHierarchy: requireStringArray(sbMap.get("key-hierarchy"), "secureBoot :key-hierarchy"),
        keyClass: requireString(sbMap.get("key-class"), "secureBoot :key-class"),
        certNamingPrefix: requireString(sbMap.get("cert-naming-prefix"), "secureBoot :cert-naming-prefix"),
      },
      display: {
        preBoot: requireString(dispMap.get("pre-boot"), "display :pre-boot"),
        runtime: requireString(dispMap.get("runtime"), "display :runtime"),
      },
    },
    qemuMimicProfile: {
      machine: requireString(qemuMap.get("machine"), "qemuMimic :machine"),
      firmware: requireString(qemuMap.get("firmware"), "qemuMimic :firmware"),
      storage: {
        device: requireString(qemuStorMap.get("device"), "qemuMimic.storage :device"),
        logicalBlockSize: requireInt(qemuStorMap.get("logical-block-size"), "qemuMimic.storage :logical-block-size"),
        physicalBlockSize: requireInt(qemuStorMap.get("physical-block-size"), "qemuMimic.storage :physical-block-size"),
        sectorFormat: requireString(qemuStorMap.get("sector-format"), "qemuMimic.storage :sector-format"),
      },
      nic: requireString(qemuMap.get("nic"), "qemuMimic :nic"),
      display: requireString(qemuMap.get("display"), "qemuMimic :display"),
      evidenceLevel: requireString(qemuMap.get("evidence-level"), "qemuMimic :evidence-level"),
      physicalScorePct: requireInt(qemuMap.get("physical-score-pct"), "qemuMimic :physical-score-pct"),
      neverCountsAsPhysicalAcceptance: requireBool(qemuMap.get("never-counts-as-physical-acceptance"), "qemuMimic :never-counts-as-physical-acceptance"),
    },
  };

  const aospCompatAnchor: AospCompatAnchorModel = {
    profilePath: requireString(anchorClauseMap.get("profile-path"), "anchor :profile-path"),
    schema: requireString(anchorClauseMap.get("schema"), "anchor :schema"),
    id: requireString(anchorClauseMap.get("profile-id"), "anchor :profile-id"),
    otehonRepository: requireString(anchorClauseMap.get("otehon-repository"), "anchor :otehon-repository"),
    manifestCommit: requireString(anchorClauseMap.get("manifest-commit"), "anchor :manifest-commit"),
    projectCount: requireInt(anchorClauseMap.get("project-count"), "anchor :project-count"),
    vmKind: requireString(anchorClauseMap.get("vm-kind"), "anchor :vm-kind"),
    allowLinuxVmPremise: requireBool(anchorClauseMap.get("allow-linux-vm-premise"), "anchor :allow-linux-vm-premise"),
    otehonRuntimeFallback: requireBool(anchorClauseMap.get("otehon-runtime-fallback"), "anchor :otehon-runtime-fallback"),
    otehonReleaseRoute: requireBool(anchorClauseMap.get("otehon-release-route"), "anchor :otehon-release-route"),
    countQemuAsCts: requireBool(anchorClauseMap.get("count-qemu-as-cts"), "anchor :count-qemu-as-cts"),
    unverifiedEqualsUnachieved: requireBool(anchorClauseMap.get("unverified-equals-unachieved"), "anchor :unverified-equals-unachieved"),
    receiptCidType: requireString(anchorClauseMap.get("receipt-cid-type"), "anchor :receipt-cid-type"),
    oracleVectorFamilies: requireStringArray(anchorClauseMap.get("oracle-vector-families"), "anchor :oracle-vector-families"),
    allowedOracleProps: requireStringArray(anchorClauseMap.get("allowed-oracle-props"), "anchor :allowed-oracle-props"),
  };

  const bundle: SonzaiBundleModel = {
    provenance: { hardwareAndProfile: mod7735.provenance, aospCompat: modAosp.provenance },
    distributionProfile,
    hardwareProfile,
    aospCompatAnchor,
    surfaces,
    gates,
    physicalPreflightContracts,
    gateActions,
    projections,
  };

  enforceDomainInvariants(bundle);
  return bundle;
}

function enforceDomainInvariants(bundle: SonzaiBundleModel): void {
  const {
    distributionProfile: p,
    hardwareProfile: hw,
    aospCompatAnchor: anchor,
    surfaces,
    gates,
    physicalPreflightContracts,
    gateActions,
  } = bundle;

  // 1. KOTOBA-296 anti-conflation & physical gate ceiling
  if (
    p.physicalScorePct !== 0 ||
    p.physicalReferenceMachine.physicalScorePct !== 0 ||
    p.physicalReferenceMachine.physicalAcceptanceStatus !== "unverified" ||
    p.physicalAcceptanceStatus !== "unverified" ||
    p.strictHardwareVerified !== false ||
    p.requiresOwnerPhysicalGate !== true ||
    hw.physicalScorePct !== 0 ||
    hw.physicalAcceptanceStatus !== "unverified" ||
    hw.strictHardwareVerified !== false ||
    hw.requiresOwnerPhysicalGate !== true ||
    hw.qemuMimicProfile.physicalScorePct !== 0 ||
    hw.qemuMimicProfile.neverCountsAsPhysicalAcceptance !== true ||
    p.invariants.verificationSeparation.unverifiedEqualsUnachieved !== true ||
    p.invariants.verificationSeparation.qemuNeverCountsAsPhysical !== true ||
    p.invariants.verificationSeparation.cuttlefishNeverCountsAsPhysical !== true ||
    p.invariants.verificationSeparation.requireThirdPartyReadbackForPhysicalP5 !== true
  ) {
    throw new SonzaiCodegenError(
      "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION",
      "KOTOBA-296 physical gate invariant violated: physicalScorePct must remain 0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
    );
  }

  // 2. Otehon non-fallback (AWAI-160 / ADR-0026 D18)
  if (
    p.otehonOracle.runtimeFallbackAllowed !== false ||
    p.invariants.selfhostLanguage !== "kotoba" ||
    p.invariants.selfhostCompiler !== "amu" ||
    p.invariants.selfhostOnly !== true ||
    p.invariants.noAospRuntimeFallback !== true ||
    p.invariants.runtimeFallbackToLineageOs !== false ||
    p.invariants.noOtehonInReleaseRoute !== true ||
    anchor.otehonRuntimeFallback !== false ||
    anchor.otehonReleaseRoute !== false
  ) {
    throw new SonzaiCodegenError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "AWAI-160 / ADR-0026 D18 Otehon non-fallback invariant violated.",
    );
  }

  // 3. Otehon baseline pin
  if (
    p.otehonOracle.repository !== "network-awai/awai-os" ||
    p.otehonOracle.lineageosVersion !== "24.0" ||
    p.otehonOracle.androidVersion !== "17" ||
    p.otehonOracle.manifestCommit !== "913c6baa" ||
    p.otehonOracle.projectCount !== 1264 ||
    anchor.manifestCommit !== "913c6baa" ||
    anchor.projectCount !== 1264
  ) {
    throw new SonzaiCodegenError(
      "ERR_OTEHON_BASELINE_INVARIANT",
      "Otehon baseline pin mismatch (expected network-awai/awai-os LineageOS 24.0 / Android 17 @ 913c6baa, 1264 projects).",
    );
  }

  // 4. Android OS VM only (ADR-0011)
  if (
    p.otehonOracle.oracleVm.vmKind !== "awai-vm-android" ||
    containsRetiredLinuxToken(p.otehonOracle.oracleVm.vmKind) ||
    p.invariants.noLinuxVmPremise !== true ||
    !p.otehonOracle.oracleVm.retiredVmKinds.includes("awai-vm-linux") ||
    !p.otehonOracle.oracleVm.retiredVmKinds.includes("lima-linux") ||
    anchor.vmKind !== "awai-vm-android" ||
    anchor.allowLinuxVmPremise !== false
  ) {
    throw new SonzaiCodegenError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "ADR-0011 violated: only awai-vm-android (Android 17 Cuttlefish on KVM gad) is permitted.",
    );
  }

  // 5. Storage 512e & 14-partition A/B GPT
  const s = hw.storage;
  if (
    s.diskBytes !== EXPECTED_DISK_BYTES ||
    s.sectorFormat !== "512e" ||
    s.logicalSectorBytes !== 512 ||
    s.physicalSectorBytes !== 4096 ||
    s.reject4Kn !== true ||
    p.invariants.verificationSeparation.require512eLogicalSectors !== true ||
    hw.qemuMimicProfile.storage.logicalBlockSize !== 512 ||
    s.gpt.partitionCount !== 14 ||
    s.gpt.partitions.length !== 14
  ) {
    throw new SonzaiCodegenError(
      "ERR_STORAGE_512E_GPT_INVARIANT",
      "Reference NVMe storage must be 256,060,514,304 B 512e with 14 A/B GPT partitions.",
    );
  }
  const totalSectors = EXPECTED_DISK_BYTES / 512;
  let prevEnd = 34;
  for (let i = 0; i < s.gpt.partitions.length; i++) {
    const part = s.gpt.partitions[i];
    if (part.number !== i + 1 || part.firstLba < prevEnd || part.sectors <= 0) {
      throw new SonzaiCodegenError(
        "ERR_STORAGE_512E_GPT_INVARIANT",
        `GPT partition ${part.name} has non-monotonic or invalid LBA bounds.`,
      );
    }
    prevEnd = part.firstLba + part.sectors;
    if (prevEnd > totalSectors - 33) {
      throw new SonzaiCodegenError(
        "ERR_STORAGE_512E_GPT_INVARIANT",
        `GPT partition ${part.name} exceeds usable 512e disk sectors.`,
      );
    }
  }

  // 6. Yellow Carp 12 blobs, Secure Boot PK/KEK/db, NIC inventory
  const blobPaths = new Set(hw.gpu.yellowCarpFirmwareBlobs.map((b) => b.path));
  if (
    hw.gpu.yellowCarpFirmwareBlobCount !== 12 ||
    hw.gpu.yellowCarpFirmwareBlobs.length !== 12 ||
    EXPECTED_YELLOW_CARP_PATHS.some((ep) => !blobPaths.has(ep))
  ) {
    throw new SonzaiCodegenError(
      "ERR_GPU_YELLOW_CARP_INVARIANT",
      "Hardware must declare all 12 amdgpu/yellow_carp_*.bin firmware blobs.",
    );
  }
  const keys = hw.firmware.secureBoot.keyHierarchy;
  if (
    !hw.firmware.secureBoot.required ||
    keys.length !== EXPECTED_SECURE_BOOT_KEYS.length ||
    EXPECTED_SECURE_BOOT_KEYS.some((k, idx) => keys[idx] !== k) ||
    p.physicalReferenceMachine.uefiSecureBootKeys.some((k, idx) => k !== EXPECTED_SECURE_BOOT_KEYS[idx])
  ) {
    throw new SonzaiCodegenError(
      "ERR_SECURE_BOOT_KEY_INVARIANT",
      "Secure Boot key hierarchy must equal [PK-v1, KEK-v1, db-v1, db-v2].",
    );
  }
  const nicSet = new Set(hw.network.ethernetDrivers);
  if (EXPECTED_NIC_DRIVERS.some((d) => !nicSet.has(d))) {
    throw new SonzaiCodegenError(
      "ERR_NIC_INVENTORY_INVARIANT",
      "NIC inventory must include r8169, e1000e, and igc.",
    );
  }

  // 7. 10 Cuttlefish compat layers (1000 bp) & 55 Scorecard rows (weight 100)
  const layerWeightSum = p.cuttlefishCompatSurfaces.reduce((acc, l) => acc + l.weightBp, 0);
  if (p.cuttlefishCompatSurfaces.length !== 10 || layerWeightSum !== 1000) {
    throw new SonzaiCodegenError(
      "ERR_LAYER_WEIGHT_INVARIANT",
      `Expected 10 Cuttlefish compatibility layers summing to 1000 bp; got ${p.cuttlefishCompatSurfaces.length} / ${layerWeightSum}.`,
    );
  }
  const layerIds = new Set(p.cuttlefishCompatSurfaces.map((l) => l.surfaceId));

  const scorecardWeightSum = p.scorecardV1.rows.reduce((acc, r) => acc + r.weight, 0);
  if (
    p.scorecardV1.rows.length !== 55 ||
    p.scorecardV1.requiredRowCount !== 55 ||
    scorecardWeightSum !== 100 ||
    p.scorecardV1.requiredWeightSum !== 100 ||
    p.scorecardV1.rows.some((r) => !r.required || r.weight <= 0)
  ) {
    throw new SonzaiCodegenError(
      "ERR_SCORECARD_INVARIANT",
      `Scorecard v1 must have 55 required rows summing to weight 100; got ${p.scorecardV1.rows.length} / ${scorecardWeightSum}.`,
    );
  }
  const scorecardIds = new Set(p.scorecardV1.rows.map((r) => r.id));

  // 8. 11 P5 Readiness Gates (Gates A-K, 22 child receipts)
  const actionIds = new Set(gateActions.map((a) => a.actionId));
  const gateKeySet = new Set<string>();
  let totalChildReceipts = 0;
  if (gates.length !== 11) {
    throw new SonzaiCodegenError(
      "ERR_GATE_CONTRACT_INVARIANT",
      `Expected 11 P5 Readiness Gates (A..K); got ${gates.length}.`,
    );
  }
  for (let i = 0; i < gates.length; i++) {
    const g = gates[i];
    if (g.gate !== EXPECTED_GATE_LETTERS[i]) {
      throw new SonzaiCodegenError(
        "ERR_GATE_CONTRACT_INVARIANT",
        `Expected gate '${EXPECTED_GATE_LETTERS[i]}' at order ${i + 1}, got '${g.gate}'.`,
      );
    }
    if (!actionIds.has(g.actionRef)) {
      throw new SonzaiCodegenError(
        "ERR_GATE_CONTRACT_INVARIANT",
        `Gate ${g.gate} references undeclared action '${g.actionRef}'.`,
      );
    }
    if (
      g.physicalScorePct !== 0 ||
      g.strictHardwareVerified !== false ||
      g.requiresOwnerPhysicalGate !== true
    ) {
      throw new SonzaiCodegenError(
        "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION",
        `Gate ${g.gate} violates KOTOBA-296 ceiling invariants.`,
      );
    }
    if (
      g.evidenceLevels.length === 0 ||
      g.evidenceLevels.some((ev) => !VALID_EVIDENCE_LEVEL_SET.has(ev))
    ) {
      throw new SonzaiCodegenError(
        "ERR_GATE_CONTRACT_INVARIANT",
        `Gate ${g.gate} declares invalid or physical evidenceLevel in [${g.evidenceLevels.join(", ")}].`,
      );
    }
    if (g.childReceiptKeys.length === 0 || g.negativeFailureCodes.length === 0) {
      throw new SonzaiCodegenError(
        "ERR_GATE_CONTRACT_INVARIANT",
        `Gate ${g.gate} must declare child receipt keys and negative failure codes.`,
      );
    }
    totalChildReceipts += g.childReceiptKeys.length;
    gateKeySet.add(g.gateKey);
  }
  if (totalChildReceipts !== 25) {
    throw new SonzaiCodegenError(
      "ERR_GATE_CONTRACT_INVARIANT",
      `Expected 25 total child receipts across Gates A..K; got ${totalChildReceipts}.`,
    );
  }

  // 8b. Rule (1)/(8) Non-Destructive Comet Q & Lab LAN Physical Pre-Flight Contract
  if (physicalPreflightContracts.length !== 1) {
    throw new SonzaiCodegenError(
      "ERR_PREFLIGHT_INVENTORY_INVARIANT",
      `Expected 1 PhysicalPreflightInventoryContract; got ${physicalPreflightContracts.length}.`,
    );
  }
  const requiredPreflightFields = ["serialSha256", "abi", "imageSha256", "stopConditions", "rollbackPathVerified"];
  for (const pf of physicalPreflightContracts) {
    if (!actionIds.has(pf.actionRef)) {
      throw new SonzaiCodegenError(
        "ERR_PREFLIGHT_INVENTORY_INVARIANT",
        `Pre-flight contract ${pf.preflightId} references undeclared action '${pf.actionRef}'.`,
      );
    }
    if (
      pf.zeroNvmeWrites !== true ||
      pf.zeroOsFlashing !== true ||
      pf.expectedAbi !== "x86_64" ||
      pf.failClosedStatus !== "blocked-unverified-inventory" ||
      !pf.allowedChannels.includes("comet-q") ||
      requiredPreflightFields.some((f) => !pf.requiredInventoryFields.includes(f))
    ) {
      throw new SonzaiCodegenError(
        "ERR_PREFLIGHT_INVENTORY_INVARIANT",
        `Pre-flight contract ${pf.preflightId} violates Rule (1)/(8) non-destructive fail-closed invariants.`,
      );
    }
    if (
      pf.physicalScorePct !== 0 ||
      pf.strictHardwareVerified !== false ||
      pf.requiresOwnerPhysicalGate !== true
    ) {
      throw new SonzaiCodegenError(
        "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION",
        `Pre-flight contract ${pf.preflightId} violates KOTOBA-296 ceiling invariants.`,
      );
    }
  }

  // 9. 36 LineageOS 24 Verification Surfaces (31 / 0 / 5)
  if (surfaces.length !== 36) {
    throw new SonzaiCodegenError(
      "ERR_SURFACE_CATEGORY_INVARIANT",
      `Expected 36 LineageOS 24 verification surfaces; got ${surfaces.length}.`,
    );
  }
  const seenSurfaceIds = new Set<string>();
  let implemented = 0;
  let remainingGap = 0;
  let requiresPhysical = 0;

  for (const srf of surfaces) {
    if (seenSurfaceIds.has(srf.id)) {
      throw new SonzaiCodegenError(
        "ERR_SURFACE_CATEGORY_INVARIANT",
        `Duplicate verification surface id '${srf.id}'.`,
      );
    }
    seenSurfaceIds.add(srf.id);
    if (!layerIds.has(srf.parentSurfaceId)) {
      throw new SonzaiCodegenError(
        "ERR_SURFACE_CATEGORY_INVARIANT",
        `Surface '${srf.id}' references unknown parent layer '${srf.parentSurfaceId}'.`,
      );
    }
    for (const rowId of srf.mappedScorecardRows) {
      if (!scorecardIds.has(rowId)) {
        throw new SonzaiCodegenError(
          "ERR_SURFACE_CATEGORY_INVARIANT",
          `Surface '${srf.id}' references unknown scorecard row '${rowId}'.`,
        );
      }
    }
    for (const gateKey of srf.evidenceGates) {
      if (!gateKeySet.has(gateKey)) {
        throw new SonzaiCodegenError(
          "ERR_SURFACE_CATEGORY_INVARIANT",
          `Surface '${srf.id}' references unknown gate '${gateKey}'.`,
        );
      }
    }
    if (
      srf.status !== "unverified" ||
      srf.physicalScorePct !== 0 ||
      srf.strictHardwareVerified !== false ||
      srf.requiresOwnerPhysicalGate !== true
    ) {
      throw new SonzaiCodegenError(
        "ERR_KOTOBA296_PHYSICAL_SCORE_VIOLATION",
        `Surface '${srf.id}' violates KOTOBA-296 pre-hardware invariant.`,
      );
    }
    if (srf.category === "implementedInOracleOrQemu") implemented++;
    else if (srf.category === "remainingPreHardwareEngineeringGap") remainingGap++;
    else requiresPhysical++;
  }

  if (implemented !== 31 || remainingGap !== 0 || requiresPhysical !== 5) {
    throw new SonzaiCodegenError(
      "ERR_SURFACE_CATEGORY_INVARIANT",
      `36-surface partition must be 31/0/5; got ${implemented}/${remainingGap}/${requiresPhysical}.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Deterministic Renderers (100% Parity JSON, TS Contract, MD Doc, Tests)
// ---------------------------------------------------------------------------

function sha256Utf8(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function renderProfileJson(p: DistributionProfileModel): string {
  const inlineKeys = `[${p.physicalReferenceMachine.uefiSecureBootKeys.map((k) => JSON.stringify(k)).join(", ")}]`;
  const inlineRetired = `[${p.otehonOracle.oracleVm.retiredVmKinds.map((k) => JSON.stringify(k)).join(", ")}]`;
  const refTargets = p.otehonOracle.referenceTargets
    .map((t, i, a) => `      ${JSON.stringify(t)}${i < a.length - 1 ? "," : ""}`)
    .join("\n");
  const adrRefs = p.invariants.adrRefs
    .map((r, i, a) => `      ${JSON.stringify(r)}${i < a.length - 1 ? "," : ""}`)
    .join("\n");
  const layers = p.cuttlefishCompatSurfaces
    .map(
      (l, i, a) => `    {
      "surfaceId": ${JSON.stringify(l.surfaceId)},
      "layer": ${JSON.stringify(l.layer)},
      "name": ${JSON.stringify(l.name)},
      "weightBp": ${l.weightBp},
      "otehonOracleRef": ${JSON.stringify(l.otehonOracleRef)}
    }${i < a.length - 1 ? "," : ""}`,
    )
    .join("\n");
  const rows = p.scorecardV1.rows
    .map(
      (r, i, a) =>
        `      { "id": ${JSON.stringify(r.id)}, "category": ${JSON.stringify(r.category)}, "title": ${JSON.stringify(r.title)}, "weight": ${r.weight}, "required": ${r.required}, "requiredLevel": ${JSON.stringify(r.requiredLevel)} }${i < a.length - 1 ? "," : ""}`,
    )
    .join("\n");

  return `{
  "schema": ${JSON.stringify(p.schema)},
  "id": ${JSON.stringify(p.id)},
  "name": ${JSON.stringify(p.name)},
  "base": ${JSON.stringify(p.base)},
  "sourceRepository": ${JSON.stringify(p.sourceRepository)},
  "core": ${JSON.stringify(p.core)},
  "configurationOwner": ${JSON.stringify(p.configurationOwner)},
  "purpose": ${JSON.stringify(p.purpose)},
  "linear": {
    "epic": ${JSON.stringify(p.linear.epic)},
    "p5PhysicalAcceptance": ${JSON.stringify(p.linear.p5PhysicalAcceptance)},
    "track5FrameworkLineage": ${JSON.stringify(p.linear.track5FrameworkLineage)},
    "track6OracleQa": ${JSON.stringify(p.linear.track6OracleQa)},
    "verificationCharter": ${JSON.stringify(p.linear.verificationCharter)},
    "selfhostBoundary": ${JSON.stringify(p.linear.selfhostBoundary)},
    "handanTocScope": ${JSON.stringify(p.linear.handanTocScope)}
  },
  "physicalReferenceMachine": {
    "hardwareSpecPath": ${JSON.stringify(p.physicalReferenceMachine.hardwareSpecPath)},
    "cpu": ${JSON.stringify(p.physicalReferenceMachine.cpu)},
    "architecture": ${JSON.stringify(p.physicalReferenceMachine.architecture)},
    "codename": ${JSON.stringify(p.physicalReferenceMachine.codename)},
    "gpu": ${JSON.stringify(p.physicalReferenceMachine.gpu)},
    "storage": ${JSON.stringify(p.physicalReferenceMachine.storage)},
    "uefiSecureBootKeys": ${inlineKeys},
    "physicalAcceptanceStatus": ${JSON.stringify(p.physicalReferenceMachine.physicalAcceptanceStatus)},
    "physicalScorePct": ${p.physicalReferenceMachine.physicalScorePct}
  },
  "otehonOracle": {
    "repository": ${JSON.stringify(p.otehonOracle.repository)},
    "lineageosVersion": ${JSON.stringify(p.otehonOracle.lineageosVersion)},
    "androidVersion": ${JSON.stringify(p.otehonOracle.androidVersion)},
    "manifestCommit": ${JSON.stringify(p.otehonOracle.manifestCommit)},
    "projectCount": ${p.otehonOracle.projectCount},
    "referenceTargets": [
${refTargets}
    ],
    "role": ${JSON.stringify(p.otehonOracle.role)},
    "oracleVm": {
      "vmKind": ${JSON.stringify(p.otehonOracle.oracleVm.vmKind)},
      "runtime": ${JSON.stringify(p.otehonOracle.oracleVm.runtime)},
      "hypervisor": ${JSON.stringify(p.otehonOracle.oracleVm.hypervisor)},
      "hostAlias": ${JSON.stringify(p.otehonOracle.oracleVm.hostAlias)},
      "hostIp": ${JSON.stringify(p.otehonOracle.oracleVm.hostIp)},
      "retiredVmKinds": ${inlineRetired}
    }
  },
  "invariants": {
    "selfhostLanguage": ${JSON.stringify(p.invariants.selfhostLanguage)},
    "selfhostCompiler": ${JSON.stringify(p.invariants.selfhostCompiler)},
    "selfhostOnly": ${p.invariants.selfhostOnly},
    "noAospRuntimeFallback": ${p.invariants.noAospRuntimeFallback},
    "runtimeFallbackToLineageOs": ${p.invariants.runtimeFallbackToLineageOs},
    "noOtehonInReleaseRoute": ${p.invariants.noOtehonInReleaseRoute},
    "noLinuxVmPremise": ${p.invariants.noLinuxVmPremise},
    "adrRefs": [
${adrRefs}
    ],
    "verificationSeparation": {
      "ruleId": ${JSON.stringify(p.invariants.verificationSeparation.ruleId)},
      "unverifiedEqualsUnachieved": ${p.invariants.verificationSeparation.unverifiedEqualsUnachieved},
      "qemuNeverCountsAsPhysical": ${p.invariants.verificationSeparation.qemuNeverCountsAsPhysical},
      "cuttlefishNeverCountsAsPhysical": ${p.invariants.verificationSeparation.cuttlefishNeverCountsAsPhysical},
      "requireThirdPartyReadbackForPhysicalP5": ${p.invariants.verificationSeparation.requireThirdPartyReadbackForPhysicalP5},
      "require512eLogicalSectors": ${p.invariants.verificationSeparation.require512eLogicalSectors},
      "harnessPath": ${JSON.stringify(p.invariants.verificationSeparation.harnessPath)}
    }
  },
  "cuttlefishCompatSurfaces": [
${layers}
  ],
  "scorecardV1": {
    "schema": ${JSON.stringify(p.scorecardV1.schema)},
    "linearRef": ${JSON.stringify(p.scorecardV1.linearRef)},
    "verificationCharter": ${JSON.stringify(p.scorecardV1.verificationCharter)},
    "requiredRowCount": ${p.scorecardV1.requiredRowCount},
    "requiredWeightSum": ${p.scorecardV1.requiredWeightSum},
    "rows": [
${rows}
    ]
  },
  "componentInstallation": ${JSON.stringify(p.componentInstallation)},
  "admission": ${JSON.stringify(p.admission)},
  "qualification": ${JSON.stringify(p.qualification)}
}
`;
}

function renderHardwareJson(hw: Hardware7735hsModel): string {
  const inlineLinear = `[${hw.linearRefs.map((r) => JSON.stringify(r)).join(", ")}]`;
  const wwids = hw.identity.nvmeWwids
    .map((w, i, a) => `      ${JSON.stringify(w)}${i < a.length - 1 ? "," : ""}`)
    .join("\n");
  const blobs = hw.gpu.yellowCarpFirmwareBlobs
    .map(
      (b, i, a) =>
        `      { "path": ${JSON.stringify(b.path)}, "subsystem": ${JSON.stringify(b.subsystem)} }${i < a.length - 1 ? "," : ""}`,
    )
    .join("\n");
  const companion = hw.gpu.companionMainlineBlobs
    .map((b, i, a) => `      ${JSON.stringify(b)}${i < a.length - 1 ? "," : ""}`)
    .join("\n");
  const partitions = hw.storage.gpt.partitions
    .map(
      (pt, i, a) => `        {
          "number": ${pt.number},
          "name": ${JSON.stringify(pt.name)},
          "firstLba": ${pt.firstLba},
          "sectors": ${pt.sectors},
          "guid": ${JSON.stringify(pt.guid)},
          "typeGuid": ${JSON.stringify(pt.typeGuid)}
        }${i < a.length - 1 ? "," : ""}`,
    )
    .join("\n");
  const ethDrivers = `[${hw.network.ethernetDrivers.map((d) => JSON.stringify(d)).join(", ")}]`;
  const intelNics = `[${hw.network.supportedIntelNics.map((d) => JSON.stringify(d)).join(", ")}]`;
  const keyHierarchy = `[${hw.firmware.secureBoot.keyHierarchy.map((k) => JSON.stringify(k)).join(", ")}]`;

  return `{
  "schema": ${JSON.stringify(hw.schema)},
  "id": ${JSON.stringify(hw.id)},
  "deviceId": ${JSON.stringify(hw.deviceId)},
  "confirmedPhysicalReference": ${hw.confirmedPhysicalReference},
  "architecture": ${JSON.stringify(hw.architecture)},
  "linearRefs": ${inlineLinear},
  "cpu": {
    "vendor": ${JSON.stringify(hw.cpu.vendor)},
    "modelName": ${JSON.stringify(hw.cpu.modelName)},
    "codename": ${JSON.stringify(hw.cpu.codename)},
    "microarchitecture": ${JSON.stringify(hw.cpu.microarchitecture)},
    "isa": ${JSON.stringify(hw.cpu.isa)},
    "cores": ${hw.cpu.cores},
    "threads": ${hw.cpu.threads},
    "cpuid": {
      "family": ${hw.cpu.cpuid.family},
      "familyHex": ${JSON.stringify(hw.cpu.cpuid.familyHex)},
      "model": ${hw.cpu.cpuid.model},
      "modelHex": ${JSON.stringify(hw.cpu.cpuid.modelHex)},
      "stepping": ${hw.cpu.cpuid.stepping},
      "hypervisorBitMustBeZero": ${hw.cpu.cpuid.hypervisorBitMustBeZero}
    },
    "sevSnpSupported": ${hw.cpu.sevSnpSupported},
    "sevSnpNote": ${JSON.stringify(hw.cpu.sevSnpNote)}
  },
  "identity": {
    "smbiosUuid": ${JSON.stringify(hw.identity.smbiosUuid)},
    "nvmeWwids": [
${wwids}
    ]
  },
  "gpu": {
    "vendor": ${JSON.stringify(hw.gpu.vendor)},
    "modelName": ${JSON.stringify(hw.gpu.modelName)},
    "codename": ${JSON.stringify(hw.gpu.codename)},
    "architecture": ${JSON.stringify(hw.gpu.architecture)},
    "computeUnits": ${hw.gpu.computeUnits},
    "driver": ${JSON.stringify(hw.gpu.driver)},
    "linuxFirmwareRelease": ${JSON.stringify(hw.gpu.linuxFirmwareRelease)},
    "linuxFirmwareRevision": ${JSON.stringify(hw.gpu.linuxFirmwareRevision)},
    "yellowCarpFirmwareBlobCount": ${hw.gpu.yellowCarpFirmwareBlobCount},
    "yellowCarpFirmwareBlobs": [
${blobs}
    ],
    "companionMainlineBlobs": [
${companion}
    ]
  },
  "storage": {
    "interface": ${JSON.stringify(hw.storage.interface)},
    "capacityGb": ${hw.storage.capacityGb},
    "diskBytes": ${hw.storage.diskBytes},
    "sectorFormat": ${JSON.stringify(hw.storage.sectorFormat)},
    "logicalSectorBytes": ${hw.storage.logicalSectorBytes},
    "physicalSectorBytes": ${hw.storage.physicalSectorBytes},
    "reject4Kn": ${hw.storage.reject4Kn},
    "gpt": {
      "scheme": ${JSON.stringify(hw.storage.gpt.scheme)},
      "diskGuid": ${JSON.stringify(hw.storage.gpt.diskGuid)},
      "partitionCount": ${hw.storage.gpt.partitionCount},
      "partitions": [
${partitions}
      ]
    }
  },
  "network": {
    "ethernetDrivers": ${ethDrivers},
    "primaryPhysicalNic": {
      "vendor": ${JSON.stringify(hw.network.primaryPhysicalNic.vendor)},
      "driver": ${JSON.stringify(hw.network.primaryPhysicalNic.driver)},
      "firmwareFamily": ${JSON.stringify(hw.network.primaryPhysicalNic.firmwareFamily)}
    },
    "supportedIntelNics": ${intelNics},
    "qemuMimicNic": ${JSON.stringify(hw.network.qemuMimicNic)}
  },
  "firmware": {
    "type": ${JSON.stringify(hw.firmware.type)},
    "secureBoot": {
      "required": ${hw.firmware.secureBoot.required},
      "keyHierarchy": ${keyHierarchy},
      "keyClass": ${JSON.stringify(hw.firmware.secureBoot.keyClass)},
      "certNamingPrefix": ${JSON.stringify(hw.firmware.secureBoot.certNamingPrefix)}
    },
    "display": {
      "preBoot": ${JSON.stringify(hw.firmware.display.preBoot)},
      "runtime": ${JSON.stringify(hw.firmware.display.runtime)}
    }
  },
  "qemuMimicProfile": {
    "machine": ${JSON.stringify(hw.qemuMimicProfile.machine)},
    "firmware": ${JSON.stringify(hw.qemuMimicProfile.firmware)},
    "storage": {
      "device": ${JSON.stringify(hw.qemuMimicProfile.storage.device)},
      "logicalBlockSize": ${hw.qemuMimicProfile.storage.logicalBlockSize},
      "physicalBlockSize": ${hw.qemuMimicProfile.storage.physicalBlockSize},
      "sectorFormat": ${JSON.stringify(hw.qemuMimicProfile.storage.sectorFormat)}
    },
    "nic": ${JSON.stringify(hw.qemuMimicProfile.nic)},
    "display": ${JSON.stringify(hw.qemuMimicProfile.display)},
    "evidenceLevel": ${JSON.stringify(hw.qemuMimicProfile.evidenceLevel)},
    "physicalScorePct": ${hw.qemuMimicProfile.physicalScorePct},
    "neverCountsAsPhysicalAcceptance": ${hw.qemuMimicProfile.neverCountsAsPhysicalAcceptance}
  }
}
`;
}

function renderContractTs(
  bundle: SonzaiBundleModel,
  profileSha256: string,
  hardwareSha256: string,
): string {
  const {
    provenance,
    distributionProfile: dp,
    hardwareProfile: hw,
    aospCompatAnchor,
    surfaces,
    gates,
    physicalPreflightContracts,
    gateActions,
    projections,
  } = bundle;
  const counts = {
    total: surfaces.length,
    implementedInOracleOrQemu: surfaces.filter((s) => s.category === "implementedInOracleOrQemu").length,
    remainingPreHardwareEngineeringGap: surfaces.filter((s) => s.category === "remainingPreHardwareEngineeringGap").length,
    requiresPhysical7735hsOrThirdPartyReadback: surfaces.filter(
      (s) => s.category === "requiresPhysical7735hsOrThirdPartyReadback",
    ).length,
  };
  const expectedChildReceiptCount = gates.reduce((acc, g) => acc + g.childReceiptKeys.length, 0);

  return `// DO NOT EDIT BY HAND.
// Generated deterministically by tools/sonzai-aiueos-codegen.mts from canonical S-form ontologies:
//   - ${provenance.hardwareAndProfile.relPath} (:cid/ontology = ${provenance.hardwareAndProfile.ontologyCid})
//   - ${provenance.aospCompat.relPath} (:cid/ontology = ${provenance.aospCompat.ontologyCid})

export const SONZAI_CONTRACT_SCHEMA = ${JSON.stringify(SONZAI_CONTRACT_SCHEMA)} as const;
export const OAC_SCHEMA_VERSION = ${JSON.stringify(OAC_SCHEMA_VERSION)} as const;
export const SONZAI_SPEC_VERSION = ${JSON.stringify(SONZAI_VERSION)} as const;

export const SONZAI_ONTOLOGY_PROVENANCE = ${JSON.stringify(
    {
      schemaVersion: OAC_SCHEMA_VERSION,
      sonzaiVersion: SONZAI_VERSION,
      hardwareAndProfile: provenance.hardwareAndProfile,
      aospCompat: provenance.aospCompat,
      generatedJsonSha256: {
        profileJson: profileSha256,
        hardwareJson: hardwareSha256,
      },
    },
    null,
    2,
  )} as const;

export const KOTOBA_296_INVARIANTS = ${JSON.stringify(
    {
      physicalScorePct: dp.physicalScorePct,
      physicalAcceptanceStatus: dp.physicalAcceptanceStatus,
      strictHardwareVerified: dp.strictHardwareVerified,
      requiresOwnerPhysicalGate: dp.requiresOwnerPhysicalGate,
      runtimeFallbackAllowed: dp.otehonOracle.runtimeFallbackAllowed,
      noAospRuntimeFallback: dp.invariants.noAospRuntimeFallback,
      runtimeFallbackToLineageOs: dp.invariants.runtimeFallbackToLineageOs,
      noOtehonInReleaseRoute: dp.invariants.noOtehonInReleaseRoute,
      noLinuxVmPremise: dp.invariants.noLinuxVmPremise,
      allowedVmKind: dp.otehonOracle.oracleVm.vmKind,
      retiredVmKinds: dp.otehonOracle.oracleVm.retiredVmKinds,
      require512eLogicalSectors: dp.invariants.verificationSeparation.require512eLogicalSectors,
      adrRefs: dp.invariants.adrRefs,
    },
    null,
    2,
  )} as const;

export const REFERENCE_HARDWARE_7735HS = ${JSON.stringify(
    {
      id: hw.id,
      deviceId: hw.deviceId,
      architecture: hw.architecture,
      cpuModel: hw.cpu.modelName,
      cpuCodename: hw.cpu.codename,
      smbiosUuid: hw.identity.smbiosUuid,
      gpuModel: hw.gpu.modelName,
      gpuCodename: hw.gpu.codename,
      yellowCarpFirmwareBlobCount: hw.gpu.yellowCarpFirmwareBlobCount,
      yellowCarpFirmwarePaths: hw.gpu.yellowCarpFirmwareBlobs.map((b) => b.path),
      diskBytes: hw.storage.diskBytes,
      sectorFormat: hw.storage.sectorFormat,
      logicalSectorBytes: hw.storage.logicalSectorBytes,
      physicalSectorBytes: hw.storage.physicalSectorBytes,
      reject4Kn: hw.storage.reject4Kn,
      gptDiskGuid: hw.storage.gpt.diskGuid,
      gptPartitionCount: hw.storage.gpt.partitionCount,
      ethernetDrivers: hw.network.ethernetDrivers,
      uefiSecureBootKeys: hw.firmware.secureBoot.keyHierarchy,
      physicalScorePct: hw.physicalScorePct,
      physicalAcceptanceStatus: hw.physicalAcceptanceStatus,
      strictHardwareVerified: hw.strictHardwareVerified,
      requiresOwnerPhysicalGate: hw.requiresOwnerPhysicalGate,
    },
    null,
    2,
  )} as const;

export const OTEHON_ORACLE_BASELINE = ${JSON.stringify(dp.otehonOracle, null, 2)} as const;

export const AOSP_COMPAT_PROFILE_ANCHOR = ${JSON.stringify(aospCompatAnchor, null, 2)} as const;

export const CUTTLEFISH_COMPAT_LAYERS = ${JSON.stringify(dp.cuttlefishCompatSurfaces, null, 2)} as const;

export const SCORECARD_V1_SUMMARY = ${JSON.stringify(
    {
      schema: dp.scorecardV1.schema,
      linearRef: dp.scorecardV1.linearRef,
      verificationCharter: dp.scorecardV1.verificationCharter,
      requiredRowCount: dp.scorecardV1.requiredRowCount,
      requiredWeightSum: dp.scorecardV1.requiredWeightSum,
      rowIds: dp.scorecardV1.rows.map((r) => r.id),
    },
    null,
    2,
  )} as const;

export const LINEAGE24_SURFACE_COUNTS = ${JSON.stringify(counts, null, 2)} as const;

export interface SonzaiLineage24SurfaceContract {
  readonly order: number;
  readonly id: string;
  readonly layer: string;
  readonly parentSurfaceId: string;
  readonly title: string;
  readonly otehonOracleRef: string;
  readonly oracleVectorFamily: string | null;
  readonly mappedScorecardRows: readonly string[];
  readonly category:
    | "implementedInOracleOrQemu"
    | "remainingPreHardwareEngineeringGap"
    | "requiresPhysical7735hsOrThirdPartyReadback";
  readonly evidenceGates: readonly string[];
  readonly rationale: string;
  readonly status: string;
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const LINEAGE24_SURFACES: readonly SonzaiLineage24SurfaceContract[] = ${JSON.stringify(surfaces, null, 2)} as const;

export interface SonzaiP5ReadinessGateContract {
  readonly order: number;
  readonly gate: string;
  readonly gateKey: string;
  readonly title: string;
  readonly actionRef: string;
  readonly toolPath: string;
  readonly committedEvidencePath: string | null;
  readonly expectedReceiptCidType: string;
  readonly evidenceLevels: readonly string[];
  readonly childReceiptKeys: readonly string[];
  readonly negativeFailureCodes: readonly string[];
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const EXPECTED_CHILD_RECEIPT_COUNT = ${expectedChildReceiptCount} as const;

export const P5_READINESS_GATES: readonly SonzaiP5ReadinessGateContract[] = ${JSON.stringify(gates, null, 2)} as const;

export interface SonzaiPhysicalPreflightInventoryContract {
  readonly displayName: string;
  readonly preflightId: string;
  readonly title: string;
  readonly actionRef: string;
  readonly toolPath: string;
  readonly committedEvidencePath: string;
  readonly expectedReceiptCidType: string;
  readonly policyRules: readonly string[];
  readonly targetDeviceClass: string;
  readonly expectedAbi: "x86_64";
  readonly allowedChannels: readonly string[];
  readonly cometQHost: string;
  readonly cometQIp: string;
  readonly requiredInventoryFields: readonly string[];
  readonly failClosedStatus: "blocked-unverified-inventory";
  readonly zeroNvmeWrites: true;
  readonly zeroOsFlashing: true;
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS: readonly SonzaiPhysicalPreflightInventoryContract[] = ${JSON.stringify(physicalPreflightContracts, null, 2)} as const;

export const P5_GATE_ACTIONS = ${JSON.stringify(gateActions, null, 2)} as const;

export const SONZAI_PROJECTIONS = ${JSON.stringify(projections, null, 2)} as const;
`;
}

function renderArchitectureMd(
  bundle: SonzaiBundleModel,
  profileSha256: string,
  hardwareSha256: string,
): string {
  const { provenance, distributionProfile: dp, hardwareProfile: hw, surfaces, gates, physicalPreflightContracts, projections } =
    bundle;
  const implCount = surfaces.filter((s) => s.category === "implementedInOracleOrQemu").length;
  const gapCount = surfaces.filter((s) => s.category === "remainingPreHardwareEngineeringGap").length;
  const physCount = surfaces.filter((s) => s.category === "requiresPhysical7735hsOrThirdPartyReadback").length;
  const childCount = gates.reduce((acc, g) => acc + g.childReceiptKeys.length, 0);

  const gateRows = gates
    .map(
      (g) =>
        `| **Gate ${g.gate}** | \`${g.gateKey}\` | \`${g.actionRef}\` | \`${g.toolPath}\` | \`${g.expectedReceiptCidType}\` | \`${g.evidenceLevels.join(", ")}\` | \`${g.childReceiptKeys.join(", ")}\` | \`${g.negativeFailureCodes.slice(0, 4).join(", ")}\` |`,
    )
    .join("\n");

  const surfaceRows = surfaces
    .map(
      (s) =>
        `| ${s.order} | \`${s.id}\` | \`${s.layer}\` | \`${s.category}\` | \`${s.evidenceGates.join(", ")}\` | \`${s.mappedScorecardRows.join(", ")}\` | \`${s.physicalScorePct}\` |`,
    )
    .join("\n");

  const projRows = projections
    .map(
      (p) =>
        `| \`${p.id}\` | \`${p.target}\` | ${p.lossDeclaration.join("; ")} |`,
    )
    .join("\n");

  const preflightRows = physicalPreflightContracts
    .map(
      (pf) =>
        `| \`${pf.preflightId}\` | \`${pf.actionRef}\` | \`${pf.toolPath}\` | \`${pf.cometQHost}\` (\`${pf.cometQIp}\`) | \`${pf.failClosedStatus}\` | \`zeroNvmeWrites=${pf.zeroNvmeWrites}\`, \`zeroOsFlashing=${pf.zeroOsFlashing}\` |`,
    )
    .join("\n");

  return `<!-- Generated from ontology/aiueos-7735hs-sonzai.kotoba (${provenance.hardwareAndProfile.ontologyCid}) and ontology/aiueos-aosp-compat-sonzai.kotoba (${provenance.aospCompat.ontologyCid}); DO NOT EDIT BY HAND. -->
# AIUEOS 7735HS x LineageOS 24 OaC-Driven Architecture (\`kotoba/oac/v1\` + \`kotoba.sonzai/v1\`)

> Generated deterministically by [\`tools/sonzai-aiueos-codegen.mts\`](../tools/sonzai-aiueos-codegen.mts). Do **not** edit by hand; regenerate via \`node tools/sonzai-aiueos-codegen.mts --write\` and verify drift-free parity with \`node tools/sonzai-aiueos-codegen.mts --check\`.

## 1. Canonical Pure S-Form Ontology Provenance (\`:cid/ontology\`)

| Module | File | DAG-CBOR Bytes | Ontology CID (\`:cid/ontology\`) | Schema |
|---|---|---:|---|---|
| \`${provenance.hardwareAndProfile.moduleName}\` | [\`${provenance.hardwareAndProfile.relPath}\`](../${provenance.hardwareAndProfile.relPath}) | ${provenance.hardwareAndProfile.dagCborByteLength} | \`${provenance.hardwareAndProfile.ontologyCid}\` | \`${provenance.hardwareAndProfile.schemaVersion}\` / \`${provenance.hardwareAndProfile.sonzaiVersion}\` |
| \`${provenance.aospCompat.moduleName}\` | [\`${provenance.aospCompat.relPath}\`](../${provenance.aospCompat.relPath}) | ${provenance.aospCompat.dagCborByteLength} | \`${provenance.aospCompat.ontologyCid}\` | \`${provenance.aospCompat.schemaVersion}\` / \`${provenance.aospCompat.sonzaiVersion}\` |

Generated Config Parity SHA-256:
- \`distributions/7735hs-lineageos24/profile.json\`: \`${profileSha256}\`
- \`distributions/7735hs-lineageos24/hardware-7735hs.json\`: \`${hardwareSha256}\`

---

## 2. Fail-Closed \`KOTOBA-296\`, \`AWAI-160\`, and \`ADR-0011\` Invariants

- **\`physicalScorePct\`**: \`${dp.physicalScorePct}\` | **\`physicalAcceptanceStatus\`**: \`${dp.physicalAcceptanceStatus}\` | **\`strictHardwareVerified\`**: \`${dp.strictHardwareVerified}\` | **\`requiresOwnerPhysicalGate\`**: \`${dp.requiresOwnerPhysicalGate}\`
- **Otehon Oracle (\`AWAI-160\` / \`ADR-0026 D18\`)**: \`${dp.otehonOracle.repository}\` (LineageOS \`${dp.otehonOracle.lineageosVersion}\` / Android \`${dp.otehonOracle.androidVersion}\`, commit \`${dp.otehonOracle.manifestCommit}\`, \`${dp.otehonOracle.projectCount}\` projects), \`runtimeFallbackAllowed: ${dp.otehonOracle.runtimeFallbackAllowed}\`, \`noAospRuntimeFallback: ${dp.invariants.noAospRuntimeFallback}\`, \`noOtehonInReleaseRoute: ${dp.invariants.noOtehonInReleaseRoute}\`
- **Android OS VM Only (\`ADR-0011\`)**: \`vmKind: ${dp.otehonOracle.oracleVm.vmKind}\` (\`${dp.otehonOracle.oracleVm.runtime}\` on \`${dp.otehonOracle.oracleVm.hypervisor}\` \`${dp.otehonOracle.oracleVm.hostAlias}\` \`${dp.otehonOracle.oracleVm.hostIp}\`); retired \`${dp.otehonOracle.oracleVm.retiredVmKinds.join("`, `")}\`
- **Reference Hardware**: \`${hw.cpu.modelName}\` (\`${hw.cpu.codename}\`), \`${hw.gpu.modelName}\` (\`${hw.gpu.codename}\`, \`${hw.gpu.yellowCarpFirmwareBlobCount}\` firmware blobs), \`${hw.storage.diskBytes}\` B \`${hw.storage.sectorFormat}\` NVMe (\`${hw.storage.gpt.partitionCount}\` A/B GPT partitions, \`reject4Kn: ${hw.storage.reject4Kn}\`), NICs \`${hw.network.ethernetDrivers.join("`, `")}\`, UEFI Secure Boot \`${hw.firmware.secureBoot.keyHierarchy.join("`, `")}\`
- **Scorecard & Layers**: \`${dp.cuttlefishCompatSurfaces.length}\` Cuttlefish layers (\`1000\` bp) and \`${dp.scorecardV1.requiredRowCount}\` ChromeOS-grade Scorecard v1 rows (weight sum \`${dp.scorecardV1.requiredWeightSum}\`)

---

## 3. 11-Gate P5 Readiness Suite Traceability Matrix (Gates A–K, ${childCount} Child Receipts)

| Gate | Key | Action (\`Data != Authority\`) | Tool | Expected CID Type | Evidence Levels | Child Receipts | Sample Fail-Closed Codes |
|---|---|---|---|---|---|---|---|
${gateRows}

### 3.1 Non-Destructive Rule (1)/(8) Comet Q & Lab LAN Inventory Pre-Flight (Zero NVMe Writes)

| Pre-Flight ID | Action (\`Data != Authority\`) | Tool | Comet Q Target | Fail-Closed Status | Safety Invariants |
|---|---|---|---|---|---|
${preflightRows}

---

## 4. 36-Surface LineageOS 24 / AOSP Verification Matrix (${implCount} / ${gapCount} / ${physCount})

- \`implementedInOracleOrQemu\`: **${implCount}**
- \`remainingPreHardwareEngineeringGap\`: **${gapCount}**
- \`requiresPhysical7735hsOrThirdPartyReadback\`: **${physCount}**

| # | Surface ID | Layer | Category | Evidence Gates | Scorecard Rows | Physical Score % |
|---:|---|---|---|---|---|---:|
${surfaceRows}

---

## 5. Declared Projections & Loss Declarations

| Projection | Target | Loss Declaration |
|---|---|---|
${projRows}

---

## 6. Verification Commands

\`\`\`text
node tools/sonzai-aiueos-codegen.mts --check
node --test tools/*.test.mts tools/generated/*.test.mts
node tools/run-7735hs-p5-readiness-suite.mts --verify docs/evidence/7735hs-p5-readiness-20261216.json
node tools/verify-cts-vts-differential-oracle.mts --verify docs/evidence/7735hs-cts-vts-oracle-20261216.json
node tools/verify-cts-vts-widened-domains.mts --verify docs/evidence/7735hs-cts-vts-widened-20261229.json
node tools/verify-cts-vts-k4-green-cross-rerun.mts --verify docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json
node tools/verify-cts-vts-k10-cdd-platform.mts --verify docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json
node tools/verify-cts-vts-k11-framework-meiji.mts --verify docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json
node tools/probe-7735hs-cometq-inventory.mts --verify docs/evidence/7735hs-cometq-inventory-20261229.json
\`\`\`
`;
}

function renderGeneratedTestTs(bundle: SonzaiBundleModel): string {
  const { provenance } = bundle;
  return `// DO NOT EDIT BY HAND.
// Generated deterministically by tools/sonzai-aiueos-codegen.mts from canonical S-form ontologies:
//   - ${provenance.hardwareAndProfile.relPath} (:cid/ontology = ${provenance.hardwareAndProfile.ontologyCid})
//   - ${provenance.aospCompat.relPath} (:cid/ontology = ${provenance.aospCompat.ontologyCid})

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateProfileCharter } from "../aosp-oracle-harness.mts";
import { CANONICAL_LINEAGE24_VERIFICATION_SURFACES } from "../build-7735hs-p5-manifest.mts";
import {
  assertStrict512eSectorSize,
  assertStrictAndroidVmKind,
  assertStrictPreHardwarePhysicalGate,
  CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
  P5ReadinessSuiteError,
  type ReadinessSuiteOutput,
} from "../run-7735hs-p5-readiness-suite.mts";
import {
  loadAndValidateSonzaiBundle,
  parsePureKotobaSource,
} from "../sonzai-aiueos-codegen.mts";
import {
  AOSP_COMPAT_PROFILE_ANCHOR,
  CUTTLEFISH_COMPAT_LAYERS,
  EXPECTED_CHILD_RECEIPT_COUNT,
  KOTOBA_296_INVARIANTS,
  LINEAGE24_SURFACE_COUNTS,
  LINEAGE24_SURFACES,
  OTEHON_ORACLE_BASELINE,
  P5_GATE_ACTIONS,
  P5_READINESS_GATES,
  PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS,
  REFERENCE_HARDWARE_7735HS,
  SCORECARD_V1_SUMMARY,
  SONZAI_ONTOLOGY_PROVENANCE,
} from "./sonzai-7735hs-contract.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

function sha256File(relPath: string): string {
  return createHash("sha256").update(readFileSync(resolve(REPO_ROOT, relPath), "utf8"), "utf8").digest("hex");
}

test("OaC-driven SSOT CIDs match live parsed ontology modules and generated design doc header", () => {
  const bundle = loadAndValidateSonzaiBundle(REPO_ROOT);

  assert.equal(
    bundle.provenance.hardwareAndProfile.ontologyCid,
    SONZAI_ONTOLOGY_PROVENANCE.hardwareAndProfile.ontologyCid,
  );
  assert.equal(
    bundle.provenance.aospCompat.ontologyCid,
    SONZAI_ONTOLOGY_PROVENANCE.aospCompat.ontologyCid,
  );
  assert.match(bundle.provenance.hardwareAndProfile.ontologyCid, /^bafyrei[a-z2-7]{52}$/);
  assert.match(bundle.provenance.aospCompat.ontologyCid, /^bafyrei[a-z2-7]{52}$/);

  const archDoc = readFileSync(resolve(REPO_ROOT, "docs/sonzai-aiueos-architecture.generated.md"), "utf8");
  assert.ok(archDoc.includes(SONZAI_ONTOLOGY_PROVENANCE.hardwareAndProfile.ontologyCid));
  assert.ok(archDoc.includes(SONZAI_ONTOLOGY_PROVENANCE.aospCompat.ontologyCid));
});

test("OaC-driven distribution profile.json and hardware-7735hs.json preserve exact SSOT and sealed SHA-256 parity", () => {
  const bundle = loadAndValidateSonzaiBundle(REPO_ROOT);
  const profileJson = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/profile.json"), "utf8"),
  ) as Record<string, unknown>;
  const hardwareJson = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/hardware-7735hs.json"), "utf8"),
  ) as Record<string, unknown>;

  assert.equal(sha256File("distributions/7735hs-lineageos24/profile.json"), SONZAI_ONTOLOGY_PROVENANCE.generatedJsonSha256.profileJson);
  assert.equal(sha256File("distributions/7735hs-lineageos24/hardware-7735hs.json"), SONZAI_ONTOLOGY_PROVENANCE.generatedJsonSha256.hardwareJson);

  assert.equal(OTEHON_ORACLE_BASELINE.runtimeFallbackAllowed, false);
  const { runtimeFallbackAllowed: _rtFallback, ...expectedProfileOracle } = OTEHON_ORACLE_BASELINE;
  assert.deepEqual(profileJson.otehonOracle, expectedProfileOracle);
  assert.deepEqual(
    profileJson.cuttlefishCompatSurfaces,
    CUTTLEFISH_COMPAT_LAYERS.map(({ order: _order, ...layer }) => layer),
  );
  assert.equal(
    (profileJson.physicalReferenceMachine as { physicalScorePct: number }).physicalScorePct,
    0,
  );
  assert.equal(
    (profileJson.invariants as { noAospRuntimeFallback: boolean }).noAospRuntimeFallback,
    true,
  );
  assert.equal(
    (profileJson.scorecardV1 as { rows: Array<{ id: string }> }).rows.length,
    SCORECARD_V1_SUMMARY.requiredRowCount,
  );
  assert.deepEqual(
    (profileJson.scorecardV1 as { rows: Array<{ id: string }> }).rows.map((r) => r.id),
    SCORECARD_V1_SUMMARY.rowIds,
  );
  assert.equal((hardwareJson.identity as { smbiosUuid: string }).smbiosUuid, REFERENCE_HARDWARE_7735HS.smbiosUuid);
  assert.equal((hardwareJson.storage as { diskBytes: number }).diskBytes, REFERENCE_HARDWARE_7735HS.diskBytes);
  assert.equal(
    (hardwareJson.gpu as { yellowCarpFirmwareBlobCount: number }).yellowCarpFirmwareBlobCount,
    bundle.hardwareProfile.gpu.yellowCarpFirmwareBlobCount,
  );
});

test("OaC-driven 36 LineageOS 24 verification surfaces match build-7735hs-p5-manifest.mts and run-7735hs-p5-readiness-suite.mts 1-to-1", () => {
  assert.equal(LINEAGE24_SURFACES.length, 36);
  assert.deepEqual(LINEAGE24_SURFACE_COUNTS, {
    total: 36,
    implementedInOracleOrQemu: 31,
    remainingPreHardwareEngineeringGap: 0,
    requiresPhysical7735hsOrThirdPartyReadback: 5,
  });

  assert.equal(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.length, LINEAGE24_SURFACES.length);

  for (let i = 0; i < LINEAGE24_SURFACES.length; i++) {
    const s = LINEAGE24_SURFACES[i];
    const m = CANONICAL_LINEAGE24_VERIFICATION_SURFACES[i];
    const cls = CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS[s.id];

    assert.equal(s.id, m.id);
    assert.equal(s.layer, m.layer);
    assert.equal(s.parentSurfaceId, m.parentSurfaceId);
    assert.equal(s.title, m.title);
    assert.equal(s.otehonOracleRef, m.otehonOracleRef);
    assert.equal(s.oracleVectorFamily, m.oracleVectorFamily);
    assert.deepEqual([...s.mappedScorecardRows], m.mappedScorecardRows);
    assert.equal(s.status, m.status);
    assert.equal(s.physicalScorePct, 0);
    assert.equal(s.requiresOwnerPhysicalGate, true);

    assert.ok(cls, \`Missing classification rule in readiness suite for \${s.id}\`);
    assert.equal(s.category, cls.category);
    assert.deepEqual([...s.evidenceGates], cls.evidenceGates);
    assert.equal(s.rationale, cls.rationale);
  }
});

test("OaC-driven 11-Gate (A-K) registry and 25 child receipts match readiness suite and committed evidence receipt", () => {
  assert.equal(P5_READINESS_GATES.length, 11);
  assert.equal(P5_GATE_ACTIONS.length, 12);
  assert.equal(EXPECTED_CHILD_RECEIPT_COUNT, 25);

  const compositeReceipt = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "docs/evidence/7735hs-p5-readiness-20261216.json"), "utf8"),
  ) as ReadinessSuiteOutput;

  assert.equal(
    compositeReceipt.sourceBindings.profileSha256,
    sha256File("distributions/7735hs-lineageos24/profile.json"),
  );
  assert.equal(
    compositeReceipt.sourceBindings.hardwareSha256,
    sha256File("distributions/7735hs-lineageos24/hardware-7735hs.json"),
  );

  const receiptChildKeys = new Set(Object.keys(compositeReceipt.childReceipts));
  const receiptGateKeys = new Set(Object.keys(compositeReceipt.gates));

  let childKeyCount = 0;
  for (const gate of P5_READINESS_GATES) {
    assert.ok(receiptGateKeys.has(gate.gateKey), \`Committed receipt missing gate \${gate.gateKey}\`);
    for (const childKey of gate.childReceiptKeys) {
      assert.ok(receiptChildKeys.has(childKey), \`Committed receipt missing childReceipt \${childKey}\`);
      const child = compositeReceipt.childReceipts[childKey as keyof typeof compositeReceipt.childReceipts];
      assert.equal(child.gate, gate.gate);
      assert.equal(child.receiptCidType, gate.expectedReceiptCidType);
      assert.ok(
        gate.evidenceLevels.includes(child.evidenceLevel),
        \`Gate \${gate.gate} unexpected evidenceLevel \${child.evidenceLevel}\`,
      );
      childKeyCount++;
    }
    if (gate.committedEvidencePath) {
      assert.match(sha256File(gate.committedEvidencePath), /^[0-9a-f]{64}$/);
    }
    assert.ok(gate.negativeFailureCodes.length > 0);
    assert.equal(gate.physicalScorePct, 0);
    assert.equal(gate.strictHardwareVerified, false);
    assert.equal(gate.requiresOwnerPhysicalGate, true);
  }
  assert.equal(childKeyCount, 25);
});

test("OaC-driven Rule (1)/(8) Comet Q 7735HS inventory pre-flight contract matches committed evidence receipt", () => {
  assert.equal(PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS.length, 1);
  const pf = PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS[0];
  assert.equal(pf.preflightId, "7735hs-cometq-inventory");
  assert.equal(pf.expectedAbi, "x86_64");
  assert.equal(pf.failClosedStatus, "blocked-unverified-inventory");
  assert.equal(pf.zeroNvmeWrites, true);
  assert.equal(pf.zeroOsFlashing, true);
  assert.equal(pf.physicalScorePct, 0);
  assert.equal(pf.strictHardwareVerified, false);
  assert.equal(pf.requiresOwnerPhysicalGate, true);
  assert.match(sha256File(pf.committedEvidencePath), /^[0-9a-f]{64}$/);

  const preflightReceipt = JSON.parse(
    readFileSync(resolve(REPO_ROOT, pf.committedEvidencePath), "utf8"),
  ) as {
    receiptCidType: string;
    admissibleForPhysicalFlash: boolean;
    status: string;
    zeroNvmeWritesConfirmed: boolean;
    zeroOsFlashingConfirmed: boolean;
    zeroSecretReadsConfirmed: boolean;
    zeroPrivateKeyMaterialConfirmed: boolean;
    physicalScorePct: number;
    strictHardwareVerified: boolean;
    requiresOwnerPhysicalGate: boolean;
  };
  assert.equal(preflightReceipt.receiptCidType, pf.expectedReceiptCidType);
  assert.equal(preflightReceipt.admissibleForPhysicalFlash, false);
  assert.equal(preflightReceipt.status, "blocked-unverified-inventory");
  assert.equal(preflightReceipt.zeroNvmeWritesConfirmed, true);
  assert.equal(preflightReceipt.zeroOsFlashingConfirmed, true);
  assert.equal(preflightReceipt.zeroSecretReadsConfirmed, true);
  assert.equal(preflightReceipt.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(preflightReceipt.physicalScorePct, 0);
  assert.equal(preflightReceipt.strictHardwareVerified, false);
  assert.equal(preflightReceipt.requiresOwnerPhysicalGate, true);
});

test("OaC-driven AOSP compat profile.kotoba parses cleanly as L0 pure S-form and matches anchor invariants", () => {
  const rawProfile = readFileSync(resolve(REPO_ROOT, AOSP_COMPAT_PROFILE_ANCHOR.profilePath), "utf8");
  const forms = parsePureKotobaSource(rawProfile, AOSP_COMPAT_PROFILE_ANCHOR.profilePath);
  assert.equal(forms.length, 1);

  const charter = validateProfileCharter(REPO_ROOT);
  assert.equal(charter.passed, true);
  assert.equal(charter.pureKotobaSForm, true);
  assert.equal(charter.otehonFallbackForbidden, true);
  assert.equal(charter.linuxVmPremiseForbidden, true);
  assert.equal(charter.qemuConflationForbidden, true);
  assert.equal(charter.pinnedBaselineCommit, AOSP_COMPAT_PROFILE_ANCHOR.manifestCommit);
  assert.equal(charter.pinnedProjectCount, AOSP_COMPAT_PROFILE_ANCHOR.projectCount);
});

test("OaC-driven KOTOBA-296 ceiling, 512e sector, and ADR-0011 Android VM invariants fail closed", () => {
  assert.equal(KOTOBA_296_INVARIANTS.physicalScorePct, 0);
  assert.equal(KOTOBA_296_INVARIANTS.strictHardwareVerified, false);
  assert.equal(KOTOBA_296_INVARIANTS.requiresOwnerPhysicalGate, true);

  assert.throws(
    () =>
      assertStrictPreHardwarePhysicalGate(
        {
          evidenceLevel: "qemu",
          physicalScorePct: 1,
          strictHardwareVerified: false,
          physicalAcceptanceClaimed: false,
          requiresOwnerPhysicalGate: true,
        },
        "sonzai-oac-driven-ceiling-check",
      ),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  assert.throws(
    () => assertStrict512eSectorSize(4096, "sonzai-oac-driven-512e-check"),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_SECTOR_SIZE_NOT_512E",
  );

  assert.throws(
    () => assertStrictAndroidVmKind("awai-vm-linux", true, "sonzai-oac-driven-vm-check"),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_RETIRED_LINUX_VM_PREMISE",
  );
});
`;
}

/** Renders all 5 deterministic OaC-driven outputs keyed by repo-relative path. */
export function renderAllGeneratedOutputs(bundle: SonzaiBundleModel): Record<string, string> {
  const profileJson = renderProfileJson(bundle.distributionProfile);
  const hardwareJson = renderHardwareJson(bundle.hardwareProfile);
  const profileSha256 = sha256Utf8(profileJson);
  const hardwareSha256 = sha256Utf8(hardwareJson);
  const contractTs = renderContractTs(bundle, profileSha256, hardwareSha256);
  const architectureMd = renderArchitectureMd(bundle, profileSha256, hardwareSha256);
  const generatedTestTs = renderGeneratedTestTs(bundle);

  return {
    [GENERATED_TARGET_PATHS.profileJson]: profileJson,
    [GENERATED_TARGET_PATHS.hardwareJson]: hardwareJson,
    [GENERATED_TARGET_PATHS.contractTs]: contractTs,
    [GENERATED_TARGET_PATHS.architectureMd]: architectureMd,
    [GENERATED_TARGET_PATHS.generatedTestTs]: generatedTestTs,
  };
}

// ---------------------------------------------------------------------------
// CLI Driver (--write / --check / --repo-root)
// ---------------------------------------------------------------------------

export interface CodegenCliResult {
  ok: true;
  mode: "write" | "check";
  repoRoot: string;
  ontologies: {
    hardwareAndProfile: OntologyProvenanceRecord;
    aospCompat: OntologyProvenanceRecord;
  };
  files: string[];
}

export function runSonzaiCodegenCli(argv: string[]): CodegenCliResult {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        write: { type: "boolean", default: false },
        check: { type: "boolean", default: false },
        "repo-root": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SonzaiCodegenError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const doWrite = Boolean(parsed.values.write);
  const doCheck = Boolean(parsed.values.check);
  if (doWrite === doCheck) {
    throw new SonzaiCodegenError(
      "ERR_UNKNOWN_FLAG",
      "Specify exactly one mode flag: --write or --check.",
    );
  }

  const defaultRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const repoRoot = typeof parsed.values["repo-root"] === "string"
    ? resolve(parsed.values["repo-root"])
    : defaultRoot;

  const bundle = loadAndValidateSonzaiBundle(repoRoot);
  const rendered = renderAllGeneratedOutputs(bundle);
  const relPaths = Object.keys(rendered);

  if (doWrite) {
    for (const relPath of relPaths) {
      const abs = resolve(repoRoot, relPath);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, rendered[relPath], "utf8");
    }
    return {
      ok: true,
      mode: "write",
      repoRoot,
      ontologies: bundle.provenance,
      files: relPaths,
    };
  }

  const driftedFiles: Array<{ path: string; reason: "missing" | "content-mismatch" }> = [];
  for (const relPath of relPaths) {
    const abs = resolve(repoRoot, relPath);
    if (!existsSync(abs)) {
      driftedFiles.push({ path: relPath, reason: "missing" });
      continue;
    }
    const disk = readFileSync(abs, "utf8");
    if (disk !== rendered[relPath]) {
      driftedFiles.push({ path: relPath, reason: "content-mismatch" });
    }
  }

  if (driftedFiles.length > 0) {
    throw new SonzaiCodegenError(
      "ERR_GENERATED_ARTIFACT_DRIFT",
      `Generated outputs are out of sync with canonical .kotoba ontologies (${driftedFiles.map((d) => `${d.path}:${d.reason}`).join(", ")}); run with --write.`,
      { driftedFiles },
    );
  }

  return {
    ok: true,
    mode: "check",
    repoRoot,
    ontologies: bundle.provenance,
    files: relPaths,
  };
}

const isDirectEntry =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  try {
    const result = runSonzaiCodegenCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof SonzaiCodegenError) {
      process.stderr.write(
        `${JSON.stringify({ ok: false, errorCode: err.code, message: err.message, ...(err.details ?? {}) })}\n`,
      );
      process.exitCode = 1;
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `${JSON.stringify({ ok: false, errorCode: "ERR_UNEXPECTED", message: msg })}\n`,
      );
      process.exitCode = 1;
    }
  }
}
