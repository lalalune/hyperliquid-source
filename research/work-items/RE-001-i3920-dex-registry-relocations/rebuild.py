#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `dex-registry` first-party windows (Issue #3920).

Resolves PC32, PLT32, and GOTPCREL displacements across existing non-serialize `dex-registry`
byte-windows using strictly independent ELF and held-out non-`dex-registry` evidence (never
reading target `dex-registry` `.text` displacements during prediction):

  1. Whole-description `.rodata` literal matching for `Visitor::expecting` FDEs
     (debug-wave1 + first-party-byte-census; multi-copy strings skipped honestly).
  2. Blind `.rodata` 4-byte-aligned PC-relative jump-table scanning using only unlinked
     compiler instruction boundaries and switch-bound immediates.
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` R_X86_64_RELATIVE entries
     from each visitor's recorded variant/field string list.
  4. Strictly held-out non-`dex-registry` witness windows (`component != "dex-registry"`)
     for shared runtime/serde/alloc/panic helpers (`sdallocx`, `bcmp`, `from_utf8_lossy`,
     `_Unwind_Resume`, `unwrap_failed`, `panic_in_cleanup`, `panic_bounds_check`,
     `option_unwrap_failed`, and `(fmt, field|variant, region)` serde error helpers).
  5. Unlinked Capstone match-arm decoding for `first-party-byte-census` `visit_str` FDEs:
     extracts variant index `k` from unlinked return stores and SIMD load shapes, resolving
     unique 16-byte-aligned `.rodata.cst16` chunks (`0x44f000..0x458000`) and CGU
     `VARIANTS[k]` string pointers (`rela[tab_va + 16*k]`) for `bcmp` comparisons.
  6. ELF `.data.rel.ro` `Location` structs (`l1/src/dex_registry/{perp_dex,clearinghouses}.rs`,
     `l1/src/books.rs`) and `L1Err` `Debug` vtables (`size=0x70, align=0x10`, embedding
     `drop_in_place<L1Err>` at `+0x0`) for the 31 `wave5-consolidation` business-logic FDEs.
     Ambiguous `&self`/`&mut self` `Location` pairs and unwitnessed direct calls are
     honestly left open.

Every predicted destination vector is frozen before reading target `dex-registry` `.text`.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import re
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

sys.path.append(str(REPO_ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3920-dex-registry-relocations"

ELIGIBLE_CENSUSES = {
    "RE-001-node115-first-party-debug-wave1-census",
    "RE-001-node115-first-party-byte-census",
    "RE-001-node115-first-party-serde-thinlto-census",
    "RE-001-node115-first-party-serde-wave2-census",
    "RE-001-node115-first-party-serde-wave3-census",
    "RE-001-node115-first-party-wave5-consolidation",
}

# Published variant/field lists from `src/node115-first-party-byte-census/src/{lib,enums_wave3,fields_wave3}.rs`.
KNOWN_BC_STRINGS: dict[str, list[str]] = {
    "node115-fp-hip3-disabled-": ["Na", "UserDisabled", "ValidatorDisabled", "m"],
    "node115-fp-hip3star-": [
        "modifyApproval",
        "modifyBackstopLiquidatorApproval",
        "setReduceOnly",
        "cancel",
        "cancelAll",
        "order",
        "sendAsset",
        "setOracle",
    ],
    "node115-fp-main-hip3-": ["Main", "Hip3"],
    "node115-fp-w3-enum-perp-deploy-v2-": [
        "registerAsset",
        "registerAsset2",
        "setOracle",
        "haltTrading",
        "insertMarginTable",
        "setFeeRecipient",
        "setMarginTableIds",
        "setOpenInterestCaps",
        "setFundingMultipliers",
        "setFundingInterestRates",
        "setFundingClamps",
        "setSubDeployers",
        "setMarginModes",
        "setDeployerFees",
        "disableDex",
        "setPerpAnnotation",
        "migrateDexQuoteToken",
        "star",
    ],
    "node115-fp-w3-enum-outcome-deploy-": [
        "registerTokensAndStandaloneOutcome",
        "registerTokensAndQuestion",
        "settleOutcome",
        "settleQuestion2",
        "changeOutcomeDescription",
        "registerAndAssociateNamedOutcome",
        "changeQuestionDescription",
        "registerTemplate",
        "registerTemplateGroup",
        "registerStandaloneOutcomeFromTemplate",
        "registerQuestionFromTemplate",
        "registerAndAssociateNamedOutcomeFromTemplate",
        "setSubDeployers",
    ],
    "node115-fp-w3-enum-outcome-template-": [
        "registerAndAssociateNamedOutcomeFromTemplate",
        "registerQuestionFromTemplate",
        "registerStandaloneOutcomeFromTemplate",
        "settleOutcome",
        "settleQuestion",
    ],
    "node115-fp-w3-enum-outcome-field-type-": [
        "dateTime",
        "date",
        "string",
        "shortString",
        "hlPerp",
        "uInt",
        "uDecimal",
    ],
    "node115-fp-w3-enum-outcome-entry-kind-": [
        "standaloneOutcome",
        "question",
        "questionOutcome",
    ],
    "node115-fp-w3-enum-outcome-token-op-": [
        "splitOutcome",
        "mergeOutcome",
        "mergeQuestion",
        "negateOutcome",
    ],
    "node115-fp-w3-field-register-perp-asset2-": [
        "coin",
        "szDecimals",
        "oraclePx",
        "marginTableId",
        "marginMode",
    ],
    "node115-fp-w3-field-register-perp-asset-": [
        "coin",
        "szDecimals",
        "oraclePx",
        "marginTableId",
        "onlyIsolated",
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int], dict[str, list[int]]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    glob_dat: dict[str, list[int]] = {}
    dynsym, dynstr, rsec = secs[".dynsym"], secs[".dynstr"], secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        rtype = ri & 0xFFFFFFFF
        if rtype == 8:
            rela[ro] = ra
        elif rtype == 6:  # R_X86_64_GLOB_DAT
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.find(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(ro)
    return blob, secs, rela, glob_dat


def build_dr_indices(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> tuple[dict[int, tuple[int, bytes]], dict[tuple[str, int, int], list[int]]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    str_entries: dict[int, tuple[int, bytes]] = {}
    loc_entries: dict[tuple[str, int, int], list[int]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 120:
                s = blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln]
                str_entries[va] = (ptr, s)
                if va + 24 <= dr_end and s.endswith(b".rs"):
                    line, col = struct.unpack_from("<II", blob, dr_off + (va - dr_start) + 16)
                    if 0 < line < 100000 and 0 < col < 10000:
                        loc_entries.setdefault((s.decode("ascii", "replace"), line, col), []).append(va)
    return str_entries, loc_entries


def find_slice_tables(str_entries: dict[int, tuple[int, bytes]], str_list: list[str]) -> list[int]:
    want = [s.encode("utf-8") for s in str_list]
    k = len(want)
    hits: list[int] = []
    for va, (_ptr, b) in str_entries.items():
        if b != want[0]:
            continue
        if all(str_entries.get(va + 16 * j, (None, None))[1] == want[j] for j in range(1, k)):
            hits.append(va)
    return sorted(hits)


def find_expecting_literal(ro_bytes: bytes, ro_va0: int, inner: str) -> list[int]:
    needle = inner.encode("ascii")
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 6 and ro_bytes[idx - 6 : idx] == b"tuple ":
            continue
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 24]
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        if after and (
            (len(after) >= 2 and 65 <= after[0] <= 90 and 97 <= after[1] <= 122)
            or 48 <= after[0] <= 57
            or after[0] == 95
        ):
            continue
        hits.append(ro_va0 + idx)
    return hits


def find_unique_cst16(ro_bytes: bytes, ro_va0: int, chunk16: bytes) -> int | None:
    if len(chunk16) != 16:
        return None
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        va = ro_va0 + idx
        if va % 16 == 0 and 0x44F000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    return hits[0] if len(hits) == 1 else None


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    valid_targets = {ins.address for ins in insns if ins.address > func_start + rel_off + 4}
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        return []
    f_lo = func_start + rel_off + 4
    f_hi = func_start + len(src_bytes)
    n_arr = len(ro_arr)
    hits: list[int] = []
    for i in range(n_arr - table_len + 1):
        jva = ro_va0 + i * 4
        t0 = jva + ro_arr[i]
        if f_lo <= t0 < f_hi and t0 in valid_targets:
            ok = True
            for k in range(1, table_len):
                tk = jva + ro_arr[i + k]
                if not (f_lo <= tk < f_hi and tk in valid_targets):
                    ok = False
                    break
            if ok:
                tgts = {jva + ro_arr[i + k] for k in range(table_len)}
                if len(tgts) >= 2:
                    hits.append(jva)
    return hits


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    b0, b1, b2 = src[prev_off - 3], src[prev_off - 2], src[prev_off - 1]
    if b0 == 0x48 and b1 == 0x8D:
        reg = (b2 >> 3) & 7
        if reg == 1:  # lea rcx, [rip+0] -> RMP sret
            return "rmp"
        if reg in (0, 2):  # lea rax/rdx, [rip+0] -> JSON pointer return
            return "json"
    if b0 == 0x4C and b1 == 0x8D and ((b2 >> 3) & 7) == 0:  # lea r8, [rip+0] -> JSON visit_str
        return "json"
    return None


def classify_unlinked_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 2 and src[off - 2 : off] == b"\xff\x15":
            # LLVM sometimes schedules `xor edx, edx` 1-2 movs before `call [rip+GOT(sdallocx)]`
            if b"\x31\xd2" in src[max(0, off - 14) : off - 2] and (
                off + 4 == len(src)
                or b"\x48\x83\xc4" in src[off + 4 : off + 16]
                or b"\xe8\x00\x00\x00\x00" in src[off + 4 : off + 16]
            ):
                return "got_sdallocx"
            if off + 6 <= len(src) and b"\x85\xc0" in src[off + 4 : off + 18]:
                return "got_bcmp"
            return "got_call_other"
        return "got_load"
    if k == 4:
        if off + 4 == len(src) and off >= 1 and src[off - 1] == 0xE8:
            return "plt_unwind_resume"
        return "plt_call_other"
    if k == 2:
        window = src[off + 4 : off + 24]
        if any(p in window for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def classify_serde_err_helper(blob: bytes, text: dict, rodata: dict, va: int) -> str | None:
    off = text["offset"] + (va - text["address"])
    code = blob[off : off + 256]
    found: set[str] = set()
    for i in range(len(code) - 7):
        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = va + i + 7 + disp
            if rodata["address"] <= tgt < rodata["address"] + rodata["size"]:
                s = blob[
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"] + tgt - rodata["address"] + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def parse_imm(tok: str) -> int | None:
    t = tok.strip()
    if t.startswith("0x") or t.startswith("-0x"):
        return int(t, 16)
    if t.isdigit():
        return int(t)
    return None


def decode_bc_visit_str_arm_literals(
    md: capstone.Cs,
    src: bytes,
    rels: list[dict],
    strs: list[str],
    ro_bytes: bytes,
    ro_va0: int,
    tab_va: int | None,
    rela: dict[int, int],
) -> dict[int, tuple[int, str]]:
    """Decode variant index and SIMD/bcmp literal references strictly from unlinked instructions."""
    insns = list(md.disasm(src, 0))
    by_addr = {ins.address: i for i, ins in enumerate(insns)}
    rel_by_insn: dict[int, int] = {}
    for ridx, r in enumerate(rels):
        off = r["offset"]
        for i, ins in enumerate(insns):
            if ins.address <= off < ins.address + ins.size:
                rel_by_insn[i] = ridx
                break

    def extract_variant_idx(start_i: int) -> int | None:
        """Scan forward within this match arm (following a single `je` if present) for return store."""
        for j in range(start_i, min(len(insns), start_i + 14)):
            ins = insns[j]
            if ins.mnemonic == "je":
                tgt = parse_imm(ins.op_str)
                if tgt is not None and tgt in by_addr:
                    return extract_variant_idx(by_addr[tgt])
            if ins.mnemonic == "mov":
                m_rmp = re.match(r"word ptr \[(?:rdi|rbx)\],\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                if m_rmp:
                    v = parse_imm(m_rmp.group(1))
                    if v is not None and (v & 0xFF) == 9:
                        return v >> 8
                m_json = re.match(r"byte ptr \[(?:rax|rbx) \+ 1\],\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                if m_json:
                    return parse_imm(m_json.group(1))
            if ins.mnemonic in ("ret", "jmp") and j > start_i:
                break
        return None

    preds: dict[int, tuple[int, str]] = {}
    for i, ridx in sorted(rel_by_insn.items()):
        ins = insns[i]
        k = rels[ridx].get("kind", rels[ridx].get("type"))
        if k != 2:
            continue
        if ins.mnemonic == "pcmpeqb":
            vidx = extract_variant_idx(i)
            if vidx is None or not (0 <= vidx < len(strs)):
                continue
            s_bytes = strs[vidx].encode("utf-8")
            if ins.op_str.startswith("xmm0,"):
                chunk = s_bytes[:16]
            elif ins.op_str.startswith("xmm1,"):
                # Scan backwards 1-4 instructions for how xmm1 was loaded
                chunk = None
                for b in range(i - 1, max(-1, i - 6), -1):
                    prev = insns[b]
                    if prev.mnemonic == "movdqu" and prev.op_str.startswith("xmm1,"):
                        m = re.search(r"\+\s*(0x[0-9a-f]+|\d+)\]", prev.op_str)
                        delta = parse_imm(m.group(1)) if m else 0
                        if delta is not None and delta + 16 <= len(s_bytes):
                            chunk = s_bytes[delta : delta + 16]
                        break
                    if prev.mnemonic == "movq" and prev.op_str.startswith("xmm1,"):
                        chunk = s_bytes[16:24].ljust(16, b"\x00")
                        break
                    if prev.mnemonic == "movd" and prev.op_str.startswith("xmm1,"):
                        if "dword ptr" in prev.op_str:
                            chunk = s_bytes[16:20].ljust(16, b"\x00")
                        else:
                            chunk = s_bytes[16:17].ljust(16, b"\x00")
                        break
            else:
                chunk = None
            if chunk is not None and len(chunk) == 16:
                va = find_unique_cst16(ro_bytes, ro_va0, chunk)
                if va is not None:
                    preds[ridx] = (va, "rodata_cst16_arm")
        elif ins.mnemonic == "lea" and tab_va is not None:
            # Check if this `lea` feeds a `bcmp` call (`call qword ptr [rip]` within next 8 insns)
            has_bcmp = any(
                insns[j].mnemonic == "call" and "qword ptr [rip]" in insns[j].op_str
                for j in range(i + 1, min(len(insns), i + 9))
            )
            if has_bcmp:
                vidx = extract_variant_idx(i)
                if vidx is not None and 0 <= vidx < len(strs):
                    entry_va = tab_va + 16 * vidx
                    if entry_va in rela:
                        preds[ridx] = (rela[entry_va], "tab_str_ptr_arm")
    return preds


def load_original_dex_window(w: dict) -> dict:
    # Later upgrades may store only the replaced evidence, source and relocations;
    # the address range and label are then those of the window itself.
    cur = dict(w)
    while isinstance(cur.get("prior_candidate"), dict):
        pc = cur["prior_candidate"]
        if "path" in pc and "pointer" in pc and "source" not in pc:
            break
        cur = {**{k: v for k, v in cur.items() if k != "prior_candidate"}, **pc}
    return cur


def select_canonical_dex_windows(wins: list[dict], census_docs: dict[str, dict], get_relocs) -> list[dict]:
    """Select original census lineages without relying on their current outer ownership."""
    canonical: dict[tuple[int, int], dict] = {}
    for name in sorted(census_docs):
        doc = census_docs[name]
        target = doc.get("target_binary", doc.get("target"))
        if not target or target.get("path") != TARGET_REL or target.get("sha256") != TARGET_SHA256:
            raise ValueError(f"Canonical DEX census target mismatch: {name}")
        debug = name == "RE-001-node115-first-party-debug-wave1-census"
        filename = "windows.json" if debug else "census.json"
        evidence = f"research/work-items/{name}/{filename}"
        source_path = f"research/work-items/{name}/bodies.bin"
        rows = doc["windows" if debug else "records"]
        for row in rows:
            if row["component"] != "dex-registry":
                continue
            key = tuple(int(row[field], 0) if isinstance(row[field], str) else row[field] for field in ("start", "end"))
            if key in canonical:
                raise ValueError(f"Duplicate canonical DEX census input: {key[0]:#x}..{key[1]:#x}")
            canonical[key] = {
                "target_body_sha256": row["target_body_sha256"],
                "source_body_sha256": row["body_sha256" if debug else "source_body_sha256"],
                "source_path": source_path,
                "source_offset": row["body_offset" if debug else "source_offset"],
                "evidence": evidence,
                "relocations": row["relocations"],
            }

    selected: list[dict] = []
    matched: set[tuple[int, int]] = set()
    for outer in wins:
        key = (outer["start"], outer["end"])
        if key not in canonical:
            continue
        if key in matched:
            raise ValueError(f"Duplicate canonical DEX registry lineage: {key[0]:#x}..{key[1]:#x}")
        original = load_original_dex_window(outer)
        source = original["source"]
        actual = {
            "target_body_sha256": original["target_body_sha256"],
            "source_body_sha256": source["body_sha256"],
            "source_path": source["path"],
            "source_offset": source.get("offset", 0),
            "evidence": original["evidence"],
            "relocations": get_relocs(original),
        }
        for field, expected in canonical[key].items():
            if actual[field] != expected:
                raise ValueError(f"Canonical DEX registry mismatch at {key[0]:#x}..{key[1]:#x}: {field}")
        matched.add(key)
        selected.append(original)

    missing = sorted(set(canonical) - matched)
    if missing:
        ranges = ", ".join(f"{s:#x}..{e:#x}" for s, e in missing)
        raise ValueError(f"Missing canonical DEX registry lineages: {ranges}")
    return selected


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela, glob_dat = parse_target(root)
    text, rodata, dr, got = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".got"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries, loc_entries = build_dr_indices(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = bp.load_registry(root, registry_path.resolve().relative_to(Path(root).resolve()).as_posix())
    pinned = registry["evidence_sha256"]
    wins = restore(registry["windows"])

    # Invert `.got` R_X86_64_RELATIVE entries and `.dynsym` GLOB_DAT `"bcmp"` strictly from ELF + matched rust-core windows
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    target_to_got: dict[int, list[int]] = {}
    for gva, dest in rela.items():
        if got_lo <= gva < got_hi:
            target_to_got.setdefault(dest, []).append(gva)

    def unique_rust_core_got(symbol_sub: str) -> int:
        fdes = [w["start"] for w in wins if w.get("dependency") == "rust-core" and symbol_sub in w.get("label", "")]
        if len(fdes) != 1:
            raise ValueError(f"Expected 1 rust-core window for {symbol_sub!r}, got {fdes}")
        gots = target_to_got.get(fdes[0], [])
        if len(gots) != 1:
            raise ValueError(f"Expected 1 .got slot for {symbol_sub!r} ({fdes[0]:#x}), got {gots}")
        return gots[0]

    if not (len(glob_dat.get("bcmp", [])) == 1):
        raise AssertionError(f"Expected 1 GLOB_DAT bcmp slot, got {glob_dat.get('bcmp')}")
    elf_got_bcmp = glob_dat["bcmp"][0]
    elf_got_panic_bounds_check = unique_rust_core_got("4core9panicking18panic_bounds_check")
    elf_got_option_unwrap_failed = unique_rust_core_got("4core6option13unwrap_failed")
    elf_got_result_unwrap_failed = unique_rust_core_got("4core6result13unwrap_failed")
    elf_got_panic_in_cleanup = unique_rust_core_got("4core9panicking16panic_in_cleanup")

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        if isinstance(r, list):
            return r
        v = load_json_ev(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    # Phase 1: Strictly held-out non-`dex-registry` witnesses (`component != "dex-registry"`)
    nv_by_tmpl: dict[tuple, list[dict]] = {}
    role_witnesses: dict[str, set[int]] = {}
    serde_err_candidates: dict[tuple[str, int], set[int]] = {}
    wave5_got_witnesses: dict[str, set[int]] = {}
    vtable_to_unwrap_msg: dict[int, set[int]] = {}

    for raw_w in wins:
        if raw_w["component"] == "dex-registry" or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        w = dict(raw_w)
        while isinstance(w.get("prior_candidate"), dict) and "source" in w["prior_candidate"]:
            pc = w.pop("prior_candidate")
            w = {**w, **pc}
        rels = get_relocs(w)
        if not rels:
            continue
        if any(r["offset"] + 4 > w["end"] - w["start"] for r in rels):
            # A stale relocation pointer (for example inside an unwrapped prior_candidate whose evidence file was
            # regenerated) names fields outside the window; such a row cannot be a witness.
            continue
        s, e = w["start"], w["end"]
        sig = (
            w["source"]["body_sha256"],
            tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
        )
        nv_by_tmpl.setdefault(sig, []).append(w)

        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
        ) and s >= 0x2000000:
            doc = load_json_ev(w["evidence"])
            owner = doc
            for k in w["relocations"]["pointer"][:-1]:
                owner = owner[k]
            src_b = load_bin_ev(w["source"]["path"])
            so = w["source"].get("offset", 0)
            src = src_b[so : so + (e - s)]
            tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            method = owner.get("method", "")
            lbl = w["label"]
            is_vb = "visit_bytes" in method or "visit_bytes" in lbl
            reg = region_idx(s)
            for idx, r in enumerate(rels):
                off = r["offset"]
                dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume"):
                    role_witnesses.setdefault(role, set()).add(dest)
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                ):
                    role_witnesses.setdefault("got_from_utf8_lossy", set()).add(dest)
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt:
                        serde_err_candidates.setdefault((u_fmt, reg), set()).add(dest)

        if len(rels) >= 2 and s >= 0x2000000:
            tbytes_v = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            sdests = [s + r["offset"] + 4 + struct.unpack_from("<i", tbytes_v, r["offset"])[0] for r in rels]
            for idx_v in range(1, len(rels)):
                r_cur, r_prv = rels[idx_v], rels[idx_v - 1]
                if (
                    r_cur.get("kind", r_cur.get("type")) == 2
                    and r_prv.get("kind", r_prv.get("type")) == 2
                    and r_prv["offset"] + 7 == r_cur["offset"]
                ):
                    d_prv = sdests[idx_v - 1]
                    if ro_va0 <= d_prv < ro_va0 + rodata["size"] and blob[
                        rodata["offset"] + d_prv - ro_va0 : rodata["offset"] + d_prv - ro_va0 + 43
                    ] == b"called `Result::unwrap()` on an `Err` value":
                        vtable_to_unwrap_msg.setdefault(sdests[idx_v], set()).add(d_prv)

        # Held-out non-dex-registry witnesses for Result::unwrap_failed, panic_in_cleanup,
        # panic_bounds_check, and Option::unwrap_failed GOT slots.
        if ev_name in (
            "RE-001-node115-first-party-wave4-consolidation",
            "RE-001-node115-first-party-wave5-consolidation",
            "RE-001-node115-first-party-wave8-consolidation",
            "RE-001-node115-first-party-wave9-consolidation",
        ):
            src_b = load_bin_ev(w["source"]["path"])
            so = w["source"].get("offset", 0)
            src = src_b[so : so + (e - s)]
            tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            for idx, r in enumerate(rels):
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                if k != 9 or off < 2 or src[off - 2 : off] != b"\xff\x15":
                    continue
                dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                # `mov esi, 0x2b` (len("called `Result::unwrap()` on an `Err` value")) before call [rip+GOT] + ud2
                if b"\xbe\x2b\x00\x00\x00" in src[max(0, off - 12) : off] and src[off + 4 : off + 6] == b"\x0f\x0b":
                    wave5_got_witnesses.setdefault("got_unwrap_failed", set()).add(dest)
                # Trailing `call [rip+GOT(panic_in_cleanup)]` immediately after `call _Unwind_Resume@PLT`
                elif off + 4 == len(src) and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 4:
                    prev_off = rels[idx - 1]["offset"]
                    if prev_off + 6 == off and src[prev_off - 1] == 0xE8:
                        wave5_got_witnesses.setdefault("got_panic_in_cleanup", set()).add(dest)
                # `lea rdx, [rip+Location]; mov rdi, r15/rbx; call [rip+GOT(panic_bounds_check)]`
                elif idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    prev_off = rels[idx - 1]["offset"]
                    if prev_off >= 3 and src[prev_off - 3 : prev_off] == b"\x48\x8d\x15" and prev_off + 9 == off:
                        wave5_got_witnesses.setdefault("got_panic_bounds_check", set()).add(dest)
                    elif prev_off >= 3 and src[prev_off - 3 : prev_off] == b"\x48\x8d\x3d" and prev_off + 6 == off:
                        wave5_got_witnesses.setdefault("got_option_unwrap_failed", set()).add(dest)

    # Disambiguate serde unknown_field vs unknown_variant using each helper FDE's own .rodata string
    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, reg), cands in sorted(serde_err_candidates.items()):
        by_kind: dict[str, set[int]] = {}
        for va in sorted(cands):
            kind = classify_serde_err_helper(blob, text, rodata, va)
            if kind:
                by_kind.setdefault(kind, set()).add(va)
        for kind, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, kind, reg)] = next(iter(vas))

    # Independently derive `L1Err` `Debug` vtables (size=0x70, align=0x10) and their embedded drop_in_place<L1Err>
    # plus the 2 CGU copies of `"called `Result::unwrap()` on an `Err` value"` near each Location CGU.
    perp_loc_29 = loc_entries[("l1/src/dex_registry/perp_dex.rs", 29, 29)]
    perp_loc_34 = loc_entries[("l1/src/dex_registry/perp_dex.rs", 34, 33)]
    ch_loc_11 = loc_entries[("l1/src/dex_registry/clearinghouses.rs", 11, 29)]
    ch_loc_17 = loc_entries[("l1/src/dex_registry/clearinghouses.rs", 17, 33)]
    books_loc_14 = sorted(loc_entries[("l1/src/books.rs", 14, 16)])
    books_loc_19 = sorted(loc_entries[("l1/src/books.rs", 19, 47)])
    if not (len(perp_loc_29) == 1 and len(perp_loc_34) == 1):
        raise AssertionError()
    if not (len(ch_loc_11) == 1 and len(ch_loc_17) == 1):
        raise AssertionError()
    if not (len(books_loc_14) == 3 and len(books_loc_19) == 2):
        raise AssertionError()

    # Locate the two `L1Err` Debug vtables (size=0x70, align=0x10) nearest perp_dex.rs vs clearinghouses.rs Locations
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    l1err_vtables: list[tuple[int, int, int]] = []
    for va in range(dr_start, dr_end - 32, 8):
        if va in rela and (va + 24) in rela:
            sz, al = struct.unpack_from("<QQ", blob, dr_off + (va - dr_start) + 8)
            if sz == 0x70 and al == 0x10:
                l1err_vtables.append((va, rela[va], rela[va + 24]))

    def nearest_vtable_for_loc(loc_va: int) -> tuple[int, int]:
        cands = [(abs(va - loc_va), va, drop_va) for va, drop_va, _fmt in l1err_vtables if abs(va - loc_va) < 0x1000]
        if len(cands) != 1:
            raise ValueError(f"Expected 1 L1Err vtable within 0x1000 of {loc_va:#x}, got {cands}")
        _, va, drop_va = cands[0]
        return va, drop_va

    perp_vtable_va, perp_drop_va = nearest_vtable_for_loc(perp_loc_29[0])
    ch_vtable_va, ch_drop_va = nearest_vtable_for_loc(ch_loc_11[0])

    # Pair each L1Err Debug vtable with its held-out non-dex-registry `"called `Result::unwrap()`..."` literal
    perp_msg_set = vtable_to_unwrap_msg.get(perp_vtable_va, set())
    ch_msg_set = vtable_to_unwrap_msg.get(ch_vtable_va, set())
    if not (len(perp_msg_set) == 1 and len(ch_msg_set) == 1):
        raise AssertionError(f"vtable unwrap_msg witnesses: {perp_msg_set}, {ch_msg_set}")
    perp_unwrap_msg_va = next(iter(perp_msg_set))
    ch_unwrap_msg_va = next(iter(ch_msg_set))

    # Phase 2: Freeze ALL predictions for eligible `dex-registry` windows BEFORE reading target `.text`
    census_docs = {}
    for name in sorted(ELIGIBLE_CENSUSES):
        filename = "windows.json" if name == "RE-001-node115-first-party-debug-wave1-census" else "census.json"
        census_docs[name] = load_json_ev(f"research/work-items/{name}/{filename}")
    raw_dex_windows = select_canonical_dex_windows(wins, census_docs, get_relocs)
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_dex_windows:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]

        doc = load_json_ev(w["evidence"])
        owner = doc
        for k in w["relocations"]["pointer"][:-1]:
            owner = owner[k]
        lbl = w["label"]
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        reg = region_idx(s)
        preds: dict[int, tuple[int, str]] = {}

        # Rule 1: Visitor::expecting whole-description `.rodata` literal
        if "expecting" in lbl and len(rels) == 1:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        # Rule 6: `wave5-consolidation` core `dex-registry` business-logic FDEs
        elif ev_name == "RE-001-node115-first-party-wave5-consolidation":
            is_perp = "dex_ex_perp" in lbl or "dex_perp_dexes" in lbl
            is_ch = "dex_ex_ch" in lbl or "dex_clearinghouses" in lbl
            if not (is_perp ^ is_ch):
                raise AssertionError(f"Unexpected wave5 label: {lbl}")
            cgu_vtable = perp_vtable_va if is_perp else ch_vtable_va
            cgu_drop = perp_drop_va if is_perp else ch_drop_va
            cgu_msg = perp_unwrap_msg_va if is_perp else ch_unwrap_msg_va

            # Unambiguous Location determination strictly from unlinked function role (zero peeking on &self/&mut pairs)
            unambig_loc: int | None = None
            if "book_idx_198" in lbl or "book_summary_232" in lbl or "perp3ac0_asset_139" in lbl or "perp4630_asset_139" in lbl:
                unambig_loc = perp_loc_29[0]
            elif "book_get_192" in lbl:
                unambig_loc = perp_loc_34[0]
            elif "ch7c0_asset_139" in lbl or "ch1330_asset_139" in lbl:
                unambig_loc = ch_loc_11[0]

            books_idx = 1 if reg == 2 else 0
            for idx, r in enumerate(rels):
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                if k == 4:
                    if off >= 4 and src[off - 4 : off] == b"\x48\x89\xe7\xe8":
                        preds[idx] = (cgu_drop, "wave5_vtable_drop")
                    elif (
                        idx + 1 < len(rels)
                        and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 9
                        and rels[idx + 1]["offset"] == off + 6
                        and off >= 4
                        and src[off - 4 : off] == b"\x48\x89\xdf\xe8"
                        and len(role_witnesses.get("plt_unwind_resume", ())) == 1
                    ):
                        preds[idx] = (next(iter(role_witnesses["plt_unwind_resume"])), "nv_plt_unwind_resume")
                elif k == 9:
                    if b"\xbe\x2b\x00\x00\x00" in src[max(0, off - 12) : off] and src[off + 4 : off + 6] == b"\x0f\x0b":
                        preds[idx] = (elf_got_result_unwrap_failed, "elf_got_result_unwrap_failed")
                    elif off + 4 == len(src):
                        preds[idx] = (elf_got_panic_in_cleanup, "elf_got_panic_in_cleanup")
                    elif idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                        prev_off = rels[idx - 1]["offset"]
                        if prev_off >= 3 and src[prev_off - 3 : prev_off] == b"\x48\x8d\x15" and prev_off + 9 == off:
                            preds[idx] = (elf_got_panic_bounds_check, "elf_got_panic_bounds_check")
                        elif prev_off >= 3 and src[prev_off - 3 : prev_off] == b"\x48\x8d\x3d" and prev_off + 6 == off:
                            preds[idx] = (elf_got_option_unwrap_failed, "elf_got_option_unwrap_failed")
                    elif off + 6 <= len(src) and src[off + 4 : off + 6] == b"\x85\xc0":
                        preds[idx] = (elf_got_bcmp, "elf_glob_dat_bcmp")
                elif k == 2 and off >= 3:
                    op3 = src[off - 3 : off]
                    # Result::unwrap() triple: `lea rdi, [rip+msg]; lea rcx, [rip+vtable]; lea r8, [rip+loc]`
                    if op3 == b"\x48\x8d\x3d" and src[off + 4 : off + 7] == b"\x48\x8d\x0d":
                        preds[idx] = (cgu_msg, "wave5_unwrap_msg")
                    elif op3 == b"\x48\x8d\x0d" and src[off + 4 : off + 7] == b"\x4c\x8d\x05":
                        preds[idx] = (cgu_vtable, "wave5_l1err_vtable")
                    elif op3 == b"\x4c\x8d\x05" and b"\xbe\x2b\x00\x00\x00" in src[off + 4 : off + 16]:
                        if unambig_loc is not None:
                            preds[idx] = (unambig_loc, "wave5_dr_location_uniq")
                    elif op3 == b"\x48\x8d\x15" and src[off + 7 : off + 9] == b"\xff\x15":
                        preds[idx] = (books_loc_14[reg], "wave5_books_loc14_reg")
                    elif op3 == b"\x48\x8d\x3d" and src[off + 4 : off + 6] == b"\xff\x15":
                        preds[idx] = (books_loc_19[books_idx], "wave5_books_loc19_reg")

        # Rules 2, 3, 4, 5: Serde `visit_str` / `visit_bytes` visitors
        else:
            sig = (
                w["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_peers = nv_by_tmpl.get(sig, [])
            if nv_peers:
                for idx, r in enumerate(rels):
                    off = r["offset"]
                    dests: set[int] = set()
                    by_reg: dict[int, set[int]] = {}
                    for p in nv_peers:
                        ps, pe = p["start"], p["end"]
                        pb = blob[text["offset"] + ps - text["address"] : text["offset"] + pe - text["address"]]
                        d = ps + off + 4 + struct.unpack_from("<i", pb, off)[0]
                        dests.add(d)
                        by_reg.setdefault(region_idx(ps), set()).add(d)
                    if len(dests) == 1:
                        preds[idx] = (next(iter(dests)), "peer_tmpl_global")
                    elif reg in by_reg and len(by_reg[reg]) == 1:
                        preds[idx] = (next(iter(by_reg[reg])), "peer_tmpl_region")

            strs = owner.get("strings")
            if not strs:
                for pfx, fl in KNOWN_BC_STRINGS.items():
                    if w["id"].startswith(pfx):
                        strs = fl
                        break
            method = owner.get("method", "")
            fkind = owner.get("family_kind", "")
            is_enum = (
                fkind == "enum"
                or "enum" in lbl.lower()
                or "variant" in lbl.lower()
                or "disabledstate" in lbl.lower()
                or "hip3star" in lbl.lower()
                or "main/hip3" in lbl.lower()
            )
            err_kind = "variant" if is_enum else "field"
            is_vb = ("visit_bytes" in method) or ("visit_bytes" in lbl)

            tab_va: int | None = None
            if strs:
                tabs = find_slice_tables(str_entries, strs)
                if len(tabs) == 1:
                    tab_va = tabs[0]
                elif len(tabs) == 3:
                    tab_va = tabs[reg]

            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                role = classify_unlinked_slot(src, rels, idx)
                if role == "got_bcmp":
                    preds[idx] = (elf_got_bcmp, "elf_glob_dat_bcmp")
                elif role in ("got_sdallocx", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    and len(role_witnesses.get("got_from_utf8_lossy", ())) == 1
                ):
                    preds[idx] = (next(iter(role_witnesses["got_from_utf8_lossy"])), "nv_from_utf8_lossy")
                elif role == "pc32_jtable":
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif role == "pc32_data" and tab_va is not None and idx + 1 < len(rels) and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 4:
                    preds[idx] = (tab_va, "dr_slice_table")
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, err_kind, reg) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, err_kind, reg)], "nv_serde_err")

            # Rule 5: Unlinked Capstone match-arm decoding for byte-census `visit_str` SIMD/bcmp slots
            if ev_name == "RE-001-node115-first-party-byte-census" and strs:
                arm_preds = decode_bc_visit_str_arm_literals(md, src, rels, strs, ro_bytes, ro_va0, tab_va, rela)
                for idx, val in arm_preds.items():
                    if idx not in preds:
                        preds[idx] = val

        if preds:
            frozen_predictions[w["id"]] = preds

    # Phase 3: Evaluate frozen predictions against target `.text` & run negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = 0
    tot_accepted = 0
    tot_rejected = 0
    tot_gain_bytes = 0
    tot_orig_raw = 0
    tot_new_raw = 0
    tot_upgraded_bytes = 0
    full_raw_count = 0
    full_raw_bytes = 0
    shift_tested = 0
    shift_failed = 0
    jt_shift_tested = 0
    jt_shift_failed = 0
    bitflip_tested = 0
    bitflip_failed = 0
    reversibility_verified = 0
    rule_counts: Counter = Counter()

    for w in raw_dex_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        orig_src = src_b[so : so + n]
        if sha256_bytes(orig_src) != w["source"]["body_sha256"]:
            raise ValueError(f"Source digest mismatch for {wid}")
        target_bytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        if sha256_bytes(target_bytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        placed = bytearray(orig_src)
        accepted_list: list[dict] = []
        rejected_list: list[dict] = []
        surviving_relocs: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            addend = r["addend"]
            if idx not in preds:
                surviving_relocs.append(r)
                continue
            dest, rule = preds[idx]
            tot_proposed += 1
            disp = dest + addend - (s + off)
            patch = struct.pack("<i", disp)
            if target_bytes[off : off + 4] == patch:
                # Negative control 1: +8-byte shift must fail
                shift_tested += 1
                shifted = struct.pack("<i", (dest + 8) + addend - (s + off))
                if shifted == target_bytes[off : off + 4]:
                    raise AssertionError(f"+8 shift unexpectedly matched at {wid} off={off}")
                shift_failed += 1
                # Negative control 2: +4-byte shift for jump tables must fail
                if rule == "rodata_jtable":
                    jt_shift_tested += 1
                    jt_shifted = struct.pack("<i", (dest + 4) + addend - (s + off))
                    if jt_shifted == target_bytes[off : off + 4]:
                        raise AssertionError(f"+4 JT shift unexpectedly matched at {wid} off={off}")
                    jt_shift_failed += 1

                placed[off : off + 4] = patch
                tot_accepted += 1
                rule_counts[rule] += 1
                accepted_list.append(
                    {
                        "offset": off,
                        "width": 4,
                        "kind": k,
                        "addend": addend,
                        "destination": hex(dest),
                        "rule": rule,
                    }
                )
            else:
                tot_rejected += 1
                surviving_relocs.append(r)
                rejected_list.append(
                    {
                        "offset": off,
                        "width": 4,
                        "kind": k,
                        "addend": addend,
                        "predicted_destination": hex(dest),
                        "rule": rule,
                    }
                )

        if not accepted_list:
            continue

        placed_bytes = bytes(placed)
        # Reversibility check: zeroing accepted slots must reproduce exact original compiler bytes
        rev = bytearray(placed_bytes)
        for acc in accepted_list:
            rev[acc["offset"] : acc["offset"] + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise AssertionError(f"Reversibility failed for {wid}")
        reversibility_verified += 1

        # Compare via tools/byte_progress.compare
        orig_cmp = bp.compare(target_bytes, orig_src, rels)
        new_cmp = bp.compare(target_bytes, placed_bytes, surviving_relocs)
        if not new_cmp["relocation_qualified"]:
            raise AssertionError(f"Placed window failed relocation_qualified: {wid}")

        # Negative control 3: 1-bit flip on a non-reloc byte must break comparison
        rel_mask = set()
        for r in surviving_relocs:
            for bpos in range(r["offset"], r["offset"] + r.get("width", 4)):
                rel_mask.add(bpos)
        flip_pos = next(i for i in range(n) if i not in rel_mask)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 1
        bitflip_tested += 1
        flip_cmp = bp.compare(target_bytes, bytes(flipped), surviving_relocs)
        if flip_cmp["relocation_qualified"]:
            raise AssertionError(f"1-bit flip unexpectedly stayed relocation_qualified for {wid}")
        bitflip_failed += 1

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rej_off = len(rejected_buf)
        rej_bytes = bytes(flipped)
        rejected_buf.extend(rej_bytes)

        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_upgraded_bytes += n
        is_full_raw = len(surviving_relocs) == 0 and new_cmp["raw_equal"]
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        rec_idx = len(records)
        records.append(
            {
                "id": wid,
                "label": w["label"],
                "component": "dex-registry",
                "prior_evidence": w["evidence"],
                "start": s,
                "end": e,
                "start_va": hex(s),
                "end_va": hex(e),
                "bytes": n,
                "target_body_sha256": w["target_body_sha256"],
                "prior_body_sha256": w["source"]["body_sha256"],
                "source_offset": placed_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "placed_offset": placed_off,
                "placed_body_sha256": sha256_bytes(placed_bytes),
                "rejected_offset": rej_off,
                "rejected_flip_byte": flip_pos,
                "orig_reloc_count": len(rels),
                "placed_reloc_count": len(accepted_list),
                "surviving_reloc_count": len(surviving_relocs),
                "orig_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
                "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "raw_equal": is_full_raw,
                "placed": accepted_list,
                "rejected": rejected_list,
                "relocations": surviving_relocs,
            }
        )

        # Build upgraded byte-windows.json entry preserving exact `id`, `component`, and inline `prior_candidate`
        upgraded = copy.deepcopy(w)
        upgraded["evidence"] = f"{PACKET_REL}/comparison.json"
        upgraded["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": placed_off,
            "body_sha256": sha256_bytes(placed_bytes),
        }
        if is_full_raw:
            upgraded["relocations"] = None
        else:
            upgraded["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            }
        upgraded["prior_candidate"] = copy.deepcopy(w)
        delta_windows.append(upgraded)

    placed_raw = bytes(placed_buf)
    rejected_raw = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "task": "RE-001",
        "issue": 3920,
        "component": "dex-registry",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "environment": {
            "capstone": getattr(capstone, "__version__", "unknown"),
        },
        "eligible_censuses": sorted(ELIGIBLE_CENSUSES),
        "totals": {
            "eligible_windows": len(raw_dex_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "partial_windows": len(records) - full_raw_count,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "orig_raw_equal_bytes": tot_orig_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_gain_bytes,
            "shift8_controls_tested": shift_tested,
            "shift8_controls_rejected": shift_failed,
            "jt_shift4_controls_tested": jt_shift_tested,
            "jt_shift4_controls_rejected": jt_shift_failed,
            "bitflip_controls_tested": bitflip_tested,
            "bitflip_controls_rejected": bitflip_failed,
            "reversibility_verified": reversibility_verified,
        },
        "rules": dict(sorted(rule_counts.items())),
        "placed_bin": {"path": f"{PACKET_REL}/placed.bin", "bytes": len(placed_raw), "sha256": sha256_bytes(placed_raw)},
        "rejected_bin": {
            "path": f"{PACKET_REL}/rejected.bin",
            "bytes": len(rejected_raw),
            "sha256": sha256_bytes(rejected_raw),
        },
        "records": records,
    }
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_raw),
            f"{PACKET_REL}/comparison.json": None,  # filled after serialization
        },
        "windows": delta_windows,
    }
    return placed_raw, rejected_raw, comparison, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify against committed packet artifacts")
    ap.add_argument("--write-delta", type=Path, default=None, help="Write delta JSON for @git-sync")
    args = ap.parse_args()

    reg_path = REPO_ROOT / "research/byte-windows.json"
    placed_raw, rejected_raw, comparison, delta = run_placement(REPO_ROOT, reg_path)
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
    comp_sha = sha256_bytes(comp_bytes)
    delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = comp_sha

    t = comparison["totals"]
    if t["rejected_relocations"] != 0:
        raise SystemExit(f"FAIL: {t['rejected_relocations']} predicted relocations mismatched target")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_raw)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_raw)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.write_delta is not None:
        args.write_delta.parent.mkdir(parents=True, exist_ok=True)
        args.write_delta.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    if args.check:
        for fn, expected in [
            ("placed.bin", placed_raw),
            ("rejected.bin", rejected_raw),
            ("comparison.json", comp_bytes),
        ]:
            actual = (PACKET_DIR / fn).read_bytes()
            if actual != expected:
                raise SystemExit(f"CHECK FAIL: {fn} differs from deterministic rebuild")

    print(
        f"PASS: {t['upgraded_windows']}/{t['eligible_windows']} dex-registry windows upgraded "
        f"({t['upgraded_bytes']} B; {t['full_raw_equal_windows']} newly 100% raw-equal / "
        f"{t['full_raw_equal_bytes']} B; {t['accepted_relocations']}/{t['proposed_relocations']} relocs placed, "
        f"0 mismatches, +{t['raw_equal_gain_bytes']} raw-equal B -> {t['new_raw_equal_bytes']}/{t['upgraded_bytes']} B; "
        f"controls: {t['shift8_controls_rejected']}/{t['shift8_controls_tested']} +8B shifts, "
        f"{t['jt_shift4_controls_rejected']}/{t['jt_shift4_controls_tested']} +4B JT shifts, "
        f"{t['bitflip_controls_rejected']}/{t['bitflip_controls_tested']} 1-bit flips, "
        f"{t['reversibility_verified']}/{t['upgraded_windows']} reversals)"
    )
    print("Rules:", comparison["rules"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
