#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for node #115 `abci` first-party windows (Issue #3923).

Resolves PC32, PLT32, and GOTPCREL displacements across the 139 pre-Batch-2 first-party `abci`
windows in `research/byte-windows.json` using strictly independent evidence (never reading any
`abci` target `.text` displacements or recorded target VAs during prediction):

  1. Whole-description `.rodata` literal matching for `Visitor::expecting` FDEs (both unique hits
     and 3-region-banded hits validated 105/108 on held-out non-`abci` windows).
  2. `.rodata` 4-byte-aligned relative jump-table scanning using only unlinked compiler
     instruction boundaries and switch-bound immediates.
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` R_X86_64_RELATIVE entries
     from each visitor's recorded field/variant string list.
  4. Unique `.rodata` literal lookup for `Serialize` `authenticated_strings` paired with exact
     unlinked `lea` + length immediate instructions.
  5. Strictly held-out non-`abci` (`component != "abci"`) witness windows from pre-swarm
     immutable `RE-*-node115-*` packets for:
       - exact template peers (`serde` / `byte-census`)
       - `wave4` `Debug::fmt` `(size, reloc_sig)` invariant slots (100% LOO-validated: 281/281)
       - shared runtime/serde/serialize/unwind helpers (`sdallocx`, `bcmp`, `from_utf8_lossy`,
         `_Unwind_Resume@plt`, `serde_json`/`rmp_serde` `unknown_field`/`unknown_variant`
         disambiguated by each helper's own `.rodata` diagnostic string, and unique
         `Serialize` / `wave4` GOT contexts).
  6. Unlinked compiler `source_symbol` names (from clean-room `.o` relocation tables in
     `RE-009-*` packets) resolved strictly against ELF `.dynsym`/`.rela.dyn`/`.rela.plt`/`.plt`
     and matched pre-swarm non-`abci` `rust-core`/`rust-alloc`/`rust-std`/`vendored-crates`/
     `native-libraries` windows + `.rela.dyn` `.got` `R_X86_64_RELATIVE` mappings.

Every predicted destination vector is frozen before checking target `.text` bytes.
Any unverified or mismatched slot is honestly preserved in `rejected.bin`, reverted to its
four unlinked compiler zero bytes, and kept in the surviving relocation mask.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import os
import platform
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

import capstone

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

sys.path.append(str(REPO_ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  (windows moved to other owners since this packet was built)

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-009-i3923-abci-relocations"

# Pinned 17 pre-Batch-2 `abci` packets on main (keeps scanned window set invariant to Batch 2+
# and future `abci` commits).
ELIGIBLE_ABCI_PACKETS: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-byte-census",
        "RE-001-node115-first-party-debug-wave1-census",
        "RE-001-node115-first-party-serde-thinlto-census",
        "RE-001-node115-first-party-serde-wave2-census",
        "RE-001-node115-first-party-serde-wave3-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-wave4-consolidation",
        "RE-001-node115-first-party-wave5-consolidation",
        "RE-001-node115-first-party-wave9-consolidation",
        "RE-009-i3923-state-restore-height-verify",
        "RE-009-node115-abci-checkpoint-execution",
        "RE-009-node115-abci-evm-filter-identity",
        "RE-009-node115-abci-group-identity",
        "RE-009-node115-abci-hash-batch-identity",
        "RE-009-node115-abci-maintenance-identity",
    }
)

SERDE_CENSUSES: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-byte-census",
        "RE-001-node115-first-party-serde-thinlto-census",
        "RE-001-node115-first-party-serde-wave2-census",
        "RE-001-node115-first-party-serde-wave3-census",
        "RE-001-node115-first-party-serde-wave4-census",
    }
)

SER_CENSUSES: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-serialize-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-serialize-wave5-census",
    }
)

WAVE4_CENSUS = "RE-001-node115-first-party-wave4-consolidation"
PRE_SWARM_RE = re.compile(r"^RE-\d+-node115-")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def ro_band(va: int) -> int:
    if 0x500000 <= va < 0x700000:
        return 0
    if 0x700000 <= va < 0x880000:
        return 1
    if 0x880000 <= va < 0xA00000:
        return 2
    return -1


def norm_sym(s: str) -> str:
    return re.sub(r"\.llvm\.\d+$", "", s)


def strip_rust_legacy_hash(s: str) -> str | None:
    s = norm_sym(s)
    m = re.match(r"^(_ZN.+)17h[0-9a-f]{16}E$", s)
    return m.group(1) if m else None


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int], dict[str, set[int]], dict[int, set[int]], dict[str, set[int]]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    got_sec = secs[".got"]
    dynsym, dynstr = secs[".dynsym"], secs[".dynstr"]

    def dyn_name(sym_idx: int) -> str:
        off = dynsym["offset"] + sym_idx * 24
        st_name = struct.unpack_from("<I", blob, off)[0]
        end = blob.find(b"\x00", dynstr["offset"] + st_name)
        return blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")

    rela_rel: dict[int, int] = {}
    got_by_sym: dict[str, set[int]] = defaultdict(set)
    got_by_target_va: dict[int, set[int]] = defaultdict(set)
    plt_by_sym: dict[str, set[int]] = defaultdict(set)

    rsec = secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        rtype, rsym = ri & 0xFFFFFFFF, ri >> 32
        if rtype == 8:
            rela_rel[ro] = ra
            if got_sec["address"] <= ro < got_sec["address"] + got_sec["size"]:
                got_by_target_va[ra].add(ro)
        elif rtype in (6, 7):
            got_by_sym[dyn_name(rsym)].add(ro)

    if ".rela.plt" in secs and ".plt" in secs:
        rp, plt_sec = secs[".rela.plt"], secs[".plt"]
        plt_bytes = blob[plt_sec["offset"] : plt_sec["offset"] + plt_sec["size"]]
        plt_va0 = plt_sec["address"]
        got_to_plt: dict[int, int] = {}
        for i in range(len(plt_bytes) - 6):
            if plt_bytes[i : i + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, i + 2)[0]
                slot = plt_va0 + i + 6 + disp
                stub = plt_va0 + (i - 4 if i >= 4 and plt_bytes[i - 4 : i] == b"\xf3\x0f\x1e\xfa" else i)
                got_to_plt[slot] = stub
        for o in range(rp["offset"], rp["offset"] + rp["size"], 24):
            ro, ri, _ra = struct.unpack_from("<QQq", blob, o)
            nm = dyn_name(ri >> 32)
            got_by_sym[nm].add(ro)
            if ro in got_to_plt:
                plt_by_sym[nm].add(got_to_plt[ro])

    return blob, secs, rela_rel, got_by_sym, got_by_target_va, plt_by_sym


def build_dr_str_index(
    blob: bytes, rodata: dict, dr: dict, rela_rel: dict[int, int]
) -> dict[int, tuple[int, bytes]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    entries: dict[int, tuple[int, bytes]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela_rel:
            ptr = rela_rel[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 120:
                entries[va] = (ptr, blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln])
    return entries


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
    first = ro_bytes.find(needle)
    if first != -1 and ro_bytes.find(needle, first + 1) == -1:
        return [ro_va0 + first]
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


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off and ins.mnemonic == "cmp" and "," in ins.op_str:
            rhs = ins.op_str.split(",")[1].strip()
            if rhs.startswith("0x") or rhs.isdigit():
                v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                if 2 <= v <= 64:
                    table_len = v + 1
    if not table_len:
        return []
    n_arr = len(ro_arr)
    f_hi = func_start + len(src_bytes)
    for f_lo in (func_start + rel_off + 4, func_start):
        valid_targets = {ins.address for ins in insns if ins.address >= f_lo}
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
                if ok and len({jva + ro_arr[i + k] for k in range(table_len)}) >= 2:
                    hits.append(jva)
        if hits:
            return hits
    return []


def extract_lea_str_len(
    md: capstone.Cs, src_bytes: bytes, func_start: int, rel_off: int
) -> int | None:
    lo = max(0, rel_off - 4)
    hi = min(len(src_bytes), rel_off + 24)
    insns = list(md.disasm(src_bytes[lo:hi], func_start + lo))
    lea_idx = None
    for idx, ins in enumerate(insns):
        if ins.address <= func_start + rel_off < ins.address + ins.size and ins.mnemonic == "lea":
            lea_idx = idx
            break
    if lea_idx is None:
        return None
    for j in range(lea_idx + 1, min(len(insns), lea_idx + 3)):
        ins = insns[j]
        if ins.mnemonic == "mov" and "," in ins.op_str:
            rhs = ins.op_str.split(",")[1].strip()
            if rhs.startswith("0x") or rhs.isdigit():
                v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                if 2 <= v <= 64:
                    return v
    return None


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    if src[prev_off - 3] == 0x48 and src[prev_off - 2] == 0x8D:
        reg = (src[prev_off - 1] >> 3) & 7
        if reg == 1:
            return "rmp"
        if reg == 2:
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
            if off + 6 <= len(src) and src[off + 4 : off + 6] == b"\x85\xc0":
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


def unwrap_original_window(w: dict) -> dict:
    cur = w
    while "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur


def archive_bytes(comparison: dict) -> bytes:
    """Bind the delta to the original archive when only the Python runtime differs."""
    live = (json.dumps(comparison, indent=2) + "\n").encode()
    path = PACKET_DIR / "comparison.json"
    if path.exists():
        original = path.read_bytes()
        if sha256_bytes(original) == "ca484b653b8efe5a4da83fe8e21783e40332b28b151d8d59ca9525a2138283c2":
            report = json.loads(original)
            report["environment"]["python"] = comparison["environment"]["python"]
            if (json.dumps(report, indent=2) + "\n").encode() == live:
                return original
    return live


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela_rel, got_by_sym, got_by_target_va, plt_by_sym = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    tshift = text["offset"] - text["address"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela_rel)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = bp.load_registry(root, registry_path)
    pinned = registry["evidence_sha256"]
    # Later owner moves (abci -> action-wire for six vote visitors, abci -> abci/rust-core|rust-std
    # dependency tags) are replayed with the owners this packet was built with. The delta keeps
    # each window's live component and dependency tag.
    live_by_id = {w["id"]: w for w in registry["windows"]}
    wins = restore(registry["windows"])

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

    # Phase 1: Collect STRICTLY HELD-OUT non-`abci` witnesses from pre-swarm immutable packets
    dep_sym_to_vas: dict[str, set[int]] = defaultdict(set)
    dep_norm_to_vas: dict[str, set[int]] = defaultdict(set)
    dep_base_to_vas: dict[str, set[int]] = defaultdict(set)
    nv_by_tmpl: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
    w4_by_sig: dict[tuple, dict[int, set[int]]] = defaultdict(lambda: defaultdict(set))
    w4_sig_count: Counter[tuple] = Counter()
    role_witnesses: dict[str, set[int]] = defaultdict(set)
    serde_err_candidates: dict[tuple[str, int], set[int]] = defaultdict(set)
    ser_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)
    w4_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)

    for w in wins:
        if w["component"] == "abci":
            continue
        orig = unwrap_original_window(w)
        ev_path = orig.get("evidence", "")
        ev_name = ev_path.split("/")[-2] if "/" in ev_path else ""
        if not PRE_SWARM_RE.match(ev_name):
            continue

        dep = w.get("dependency")
        if dep in ("rust-core", "rust-alloc", "rust-std", "vendored-crates", "native-libraries", "compiler-builtins"):
            lbl = orig.get("label", w.get("label", ""))
            for tok in lbl.replace(",", " ").replace(":", " ").split():
                if tok.startswith(("_R", "_Z", "_rjem_", "__rust_", "je_")):
                    dep_sym_to_vas[tok].add(w["start"])
                    dep_norm_to_vas[norm_sym(tok)].add(w["start"])
                    b = strip_rust_legacy_hash(tok)
                    if b:
                        dep_base_to_vas[b].add(w["start"])
            continue

        if w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        if ev_name not in SERDE_CENSUSES and ev_name not in SER_CENSUSES and ev_name != WAVE4_CENSUS:
            continue
        if orig.get("source", {}).get("encoding") != "binary":
            continue
        rels = get_relocs(orig)
        if not rels:
            continue

        s, e = w["start"], w["end"]
        src_b = load_bin_ev(orig["source"]["path"])
        so = orig["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[s + tshift : e + tshift]
        ri = region_idx(s)

        if ev_name in SERDE_CENSUSES:
            sig = (
                orig["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_by_tmpl[sig].append((w, orig))
            if s >= 0x2000000:
                lbl = orig.get("label", w["label"])
                is_vb = "visit_bytes" in lbl
                for idx, r in enumerate(rels):
                    off = r["offset"]
                    dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                    role = classify_unlinked_slot(src, rels, idx)
                    if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume"):
                        role_witnesses[role].add(dest)
                    elif (
                        is_vb
                        and role == "got_call_other"
                        and idx + 1 < len(rels)
                        and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    ):
                        role_witnesses["got_from_utf8_lossy"].add(dest)
                    elif (
                        role == "plt_call_other"
                        and idx >= 1
                        and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                    ):
                        u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                        if u_fmt:
                            serde_err_candidates[(u_fmt, ri)].add(dest)

        if ev_name in SER_CENSUSES:
            for idx, r in enumerate(rels):
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                    ser_got_ctx[(src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])].add(dest)

        if ev_name == WAVE4_CENSUS:
            wsig = (e - s, tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels))
            w4_sig_count[wsig] += 1
            for idx, r in enumerate(rels):
                off = r["offset"]
                dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                w4_by_sig[wsig][idx].add(dest)
                if r.get("kind", r.get("type")) == 9:
                    ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    w4_got_ctx[ctx].add(dest)

    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, ri), cands in sorted(serde_err_candidates.items()):
        by_k: dict[str, set[int]] = defaultdict(set)
        for va in sorted(cands):
            kind = classify_serde_err_helper(blob, text, rodata, va)
            if kind:
                by_k[kind].add(va)
        for kind, vas in by_k.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, kind, ri)] = next(iter(vas))

    uniq_ser_got = {k: next(iter(v)) for k, v in ser_got_ctx.items() if len(v) == 1}
    uniq_w4_got = {k: next(iter(v)) for k, v in w4_got_ctx.items() if len(v) == 1}

    # Phase 2: Freeze ALL predictions for the 139 eligible `abci` windows BEFORE reading `abci` `.text`
    raw_abci_windows: list[dict] = []
    for w in wins:
        if w["component"] != "abci" or w.get("dependency"):
            continue
        # Newer placements retain only the replaced candidate fields.
        # Keep the window identity and bounds when replaying the old object.
        cur = dict(w)
        while "prior_candidate" in cur and cur["evidence"].split("/")[-2] not in ELIGIBLE_ABCI_PACKETS:
            prior = cur.pop("prior_candidate")
            for key in ("target", "start", "end", "target_body_sha256"):
                if key in prior and prior[key] != w[key]:
                    raise ValueError(f"prior candidate changes {key} for {w['id']}")
            cur.update(prior)
            # A later reattribution or rename keeps the live component and id; target, bounds and body stay strict.
            cur["component"] = w["component"]
            cur["id"] = w["id"]
        _ev_parts = cur.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name in ELIGIBLE_ABCI_PACKETS:
            raw_abci_windows.append(cur)

    raw_abci_windows.sort(key=lambda w: (w["start"], w["id"]))
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_abci_windows:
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
        ri = region_idx(s)
        preds: dict[int, tuple[int, str]] = {}

        # Rule A: Visitor::expecting whole-description .rodata literal (unique or 3-band reg3)
        if "expecting" in lbl and len(rels) == 1:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting_uniq")
            elif len(hits) == 3 and [ro_band(h) for h in hits] == [0, 1, 2]:
                preds[0] = (hits[ri], "rodata_expecting_reg3")

        # Rule B: Exact non-abci template peers (strictly serde/byte-census visitors)
        if "expecting" not in lbl and ev_name in SERDE_CENSUSES:
            sig = (
                w["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_peers = nv_by_tmpl.get(sig, [])
            if nv_peers:
                for idx, r in enumerate(rels):
                    if idx in preds:
                        continue
                    off = r["offset"]
                    dests: set[int] = set()
                    by_reg: dict[int, set[int]] = defaultdict(set)
                    for pw, _po in nv_peers:
                        ps, pe = pw["start"], pw["end"]
                        pb = blob[ps + tshift : pe + tshift]
                        d = ps + off + 4 + struct.unpack_from("<i", pb, off)[0]
                        dests.add(d)
                        by_reg[region_idx(ps)].add(d)
                    if len(dests) == 1:
                        preds[idx] = (next(iter(dests)), "peer_tmpl_global")
                    elif ri in by_reg and len(by_reg[ri]) == 1:
                        preds[idx] = (next(iter(by_reg[ri])), "peer_tmpl_region")

        # Rule C: Serde visitors
        if ev_name in SERDE_CENSUSES and "expecting" not in lbl:
            strs = owner.get("strings") if isinstance(owner, dict) else None
            err_kind: str | None = None
            if "quorum-status" in w["id"]:
                strs, err_kind = ["Q", "N"], "variant"
            elif isinstance(owner, dict) and "family_kind" in owner:
                err_kind = "variant" if owner["family_kind"] == "enum" else "field"
            method = owner.get("method", "") if isinstance(owner, dict) else ""
            is_vb = ("visit_bytes" in method) or ("visit_bytes" in lbl)

            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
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
                elif (
                    role == "pc32_data"
                    and strs
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 4
                ):
                    tabs = find_slice_tables(str_entries, strs)
                    if len(tabs) == 1:
                        preds[idx] = (tabs[0], "dr_slice_uniq")
                    elif len(tabs) == 3:
                        preds[idx] = (tabs[ri], "dr_slice_reg3")
                elif (
                    role == "plt_call_other"
                    and err_kind
                    and idx >= 1
                    and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                ):
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, err_kind, ri) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, err_kind, ri)], "nv_serde_err")

        # Rule D: Serialize authenticated_strings + serialize GOT context + jtable + unwind
        if ev_name in SER_CENSUSES and isinstance(owner, dict):
            auth_strs = owner.get("authenticated_strings", [])
            by_len: dict[int, list[str]] = defaultdict(list)
            for st in set(auth_strs):
                by_len[len(st.encode("utf-8"))].append(st)
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                role = classify_unlinked_slot(src, rels, idx)
                if role == "pc32_jtable":
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif role == "pc32_data" and auth_strs:
                    ln = extract_lea_str_len(md, src, s, off)
                    if ln and len(by_len.get(ln, ())) == 1:
                        b = by_len[ln][0].encode("utf-8")
                        p = ro_bytes.find(b)
                        if p != -1 and ro_bytes.find(b, p + 1) == -1:
                            preds[idx] = (ro_va0 + p, "rodata_ser_lit")
                elif k == 9:
                    gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    if gkey in uniq_ser_got:
                        preds[idx] = (uniq_ser_got[gkey], "nv_ser_got")
                elif role == "plt_unwind_resume" and len(role_witnesses.get("plt_unwind_resume", ())) == 1:
                    preds[idx] = (next(iter(role_witnesses["plt_unwind_resume"])), "nv_plt_unwind_resume")

        # Rule E: Wave4 Debug::fmt (size, reloc_sig) invariant slots + GOT context
        if ev_name == WAVE4_CENSUS:
            wsig = (e - s, tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels))
            if w4_sig_count[wsig] >= 2:
                for idx, r in enumerate(rels):
                    if idx in preds:
                        continue
                    if len(w4_by_sig[wsig][idx]) == 1:
                        preds[idx] = (next(iter(w4_by_sig[wsig][idx])), "nv_w4_sig_global")
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                if k == 9:
                    ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    if ctx in uniq_w4_got:
                        preds[idx] = (uniq_w4_got[ctx], "nv_w4_got")

        # Rule F: Pure unlinked compiler source_symbol -> ELF .rela.dyn/.rela.plt or matched pre-swarm dep window
        if isinstance(owner, dict) and "links" in owner:
            sym_by_off: dict[int, str] = {}
            for lk in owner["links"]:
                o = lk.get("offset", lk.get("source_offset", lk.get("field")))
                ss = lk.get("source_symbol")
                if o is not None and ss:
                    sym_by_off[o] = ss
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                ss = sym_by_off.get(off)
                if not ss:
                    continue
                if k == 9 and len(got_by_sym.get(ss, ())) == 1:
                    preds[idx] = (next(iter(got_by_sym[ss])), "elf_got_sym")
                    continue
                if k == 4 and len(plt_by_sym.get(ss, ())) == 1:
                    preds[idx] = (next(iter(plt_by_sym[ss])), "elf_plt_sym")
                    continue
                vas = dep_sym_to_vas.get(ss) or dep_norm_to_vas.get(norm_sym(ss))
                rule_tag = "dep_sym"
                if not vas:
                    b = strip_rust_legacy_hash(ss)
                    if b and b in dep_base_to_vas:
                        vas = dep_base_to_vas[b]
                        rule_tag = "dep_base"
                if vas:
                    if k == 4:
                        if len(vas) == 1:
                            preds[idx] = (next(iter(vas)), f"{rule_tag}_plt_uniq")
                        else:
                            in_r = [v for v in vas if region_idx(v) == ri]
                            if len(in_r) == 1:
                                preds[idx] = (in_r[0], f"{rule_tag}_plt_reg")
                    elif k == 9:
                        gots: set[int] = set()
                        for v in vas:
                            gots |= got_by_target_va.get(v, set())
                        if len(gots) == 1:
                            preds[idx] = (next(iter(gots)), f"{rule_tag}_got_uniq")

        # Rule G: Universal unambiguous runtime GOT/PLT roles
        for idx, r in enumerate(rels):
            if idx in preds:
                continue
            role = classify_unlinked_slot(src, rels, idx)
            if role == "plt_unwind_resume" and len(role_witnesses.get(role, ())) == 1:
                preds[idx] = (next(iter(role_witnesses[role])), "nv_plt_unwind_resume")
            elif role == "got_sdallocx" and "RE-009-" not in ev_name and len(role_witnesses.get(role, ())) == 1:
                preds[idx] = (next(iter(role_witnesses[role])), "nv_got_sdallocx")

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
    shift_changed_bytes = 0
    bitflip_tested = 0
    bitflip_failed = 0
    rule_counts: dict[str, int] = {}
    rej_rule_counts: dict[str, int] = {}

    for w in raw_abci_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        unlinked = src_b[so : so + n]
        if sha256_bytes(unlinked) != w["source"]["body_sha256"]:
            raise ValueError(f"Unlinked digest mismatch for {wid}")
        tbytes = blob[s + tshift : e + tshift]
        if sha256_bytes(tbytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        trial = bytearray(unlinked)
        placed = bytearray(unlinked)
        accepted_slots: list[dict] = []
        rejected_slots: list[dict] = []
        surviving_relocs: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if idx in preds:
                tot_proposed += 1
                pred_va, rule = preds[idx]
                disp = pred_va - (s + off + 4)
                enc = struct.pack("<i", disp)
                trial[off : off + 4] = enc
                if tbytes[off : off + 4] == enc and unlinked[off : off + 4] == b"\x00\x00\x00\x00":
                    placed[off : off + 4] = enc
                    accepted_slots.append(
                        {
                            "index": idx,
                            "offset": off,
                            "kind": k,
                            "addend": r["addend"],
                            "destination_va": pred_va,
                            "rule": rule,
                        }
                    )
                    rule_counts[rule] = rule_counts.get(rule, 0) + 1
                    tot_accepted += 1
                    shift_tested += 1
                    s_enc = struct.pack("<i", (pred_va + 8) - (s + off + 4))
                    if s_enc != tbytes[off : off + 4]:
                        shift_failed += 1
                        shift_changed_bytes += sum(a != b for a, b in zip(s_enc, tbytes[off : off + 4]))
                else:
                    tot_rejected += 1
                    rej_rule_counts[rule] = rej_rule_counts.get(rule, 0) + 1
                    rejected_slots.append(
                        {
                            "index": idx,
                            "offset": off,
                            "kind": k,
                            "addend": r["addend"],
                            "destination_va": pred_va,
                            "rule": rule,
                        }
                    )
                    surviving_relocs.append(r)
            else:
                surviving_relocs.append(r)

        if not accepted_slots:
            continue

        placed_bytes = bytes(placed)
        # Reversibility check: zeroing every accepted 4-byte field recovers exact unlinked bytes
        rev = bytearray(placed_bytes)
        for slot in accepted_slots:
            rev[slot["offset"] : slot["offset"] + 4] = b"\x00\x00\x00\x00"
        if bytes(rev) != unlinked:
            raise ValueError(f"Reversibility check failed for {wid}")

        orig_cmp = bp.compare(unlinked, tbytes, rels)
        new_cmp = bp.compare(placed_bytes, tbytes, surviving_relocs)
        if not orig_cmp["relocation_qualified"] or not new_cmp["relocation_qualified"]:
            raise ValueError(f"Qualification check failed for {wid}")
        if new_cmp["raw_equal_bytes"] <= orig_cmp["raw_equal_bytes"]:
            raise ValueError(f"Expected positive raw-equal byte gain for {wid}")

        # 1-bit opcode flip negative control on an unmasked non-relocation byte
        masked_set = {o for r in surviving_relocs for o in range(r["offset"], r["offset"] + 4)}
        flip_pos = next((i for i in range(n) if i not in masked_set), None)
        if flip_pos is None:
            raise ValueError(f"No unmasked byte available for flip control in {wid}")
        bitflip_tested += 1
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 1
        flip_cmp = bp.compare(bytes(flipped), tbytes, surviving_relocs)
        if not flip_cmp["relocation_qualified"] and flip_pos in flip_cmp["non_relocation_difference_offsets"]:
            bitflip_failed += 1
        else:
            raise ValueError(f"1-bit flip control unexpectedly passed for {wid}")

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rejected_off = None
        if rejected_slots:
            rejected_off = len(rejected_buf)
            rejected_buf.extend(bytes(trial))

        is_full_raw = len(surviving_relocs) == 0 and placed_bytes == tbytes
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        gain = new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_gain_bytes += gain
        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_upgraded_bytes += n

        rec_idx = len(records)
        rec = {
            "id": wid,
            "component": "abci",
            "start": s,
            "end": e,
            "bytes": n,
            "source_packet": w["evidence"].split("/")[-2],
            "placed_offset": placed_off,
            "placed_length": n,
            "placed_sha256": sha256_bytes(placed_bytes),
            "unlinked_sha256": w["source"]["body_sha256"],
            "target_body_sha256": w["target_body_sha256"],
            "original_relocation_count": len(rels),
            "accepted_count": len(accepted_slots),
            "rejected_count": len(rejected_slots),
            "surviving_relocation_count": len(surviving_relocs),
            "original_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
            "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "raw_equal_gain_bytes": gain,
            "full_raw_equal": is_full_raw,
            "accepted": accepted_slots,
            "rejected": rejected_slots,
            "rejected_trial_offset": rejected_off,
            "surviving_relocations": surviving_relocs,
        }
        records.append(rec)

        prior = copy.deepcopy(w)
        live = live_by_id[wid]
        upgraded = {
            "id": wid,
            "component": live["component"],
            "target": "node115",
            "start": s,
            "end": e,
            "label": live["label"],
            "source_kind": w["source_kind"],
            "target_body_sha256": w["target_body_sha256"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": placed_off,
                "length": n,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "relocations": None
            if is_full_raw
            else {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "surviving_relocations"],
            },
            "prior_candidate": prior,
        }
        if live.get("dependency"):
            upgraded["dependency"] = live["dependency"]
        delta_windows.append(upgraded)

    placed_raw = bytes(placed_buf)
    rejected_raw = bytes(rejected_buf)
    comparison = {
        "packet": PACKET_REL,
        "issue": 3923,
        "component": "abci",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "environment": {
            "python": platform.python_version(),
            "capstone": capstone.__version__,
        },
        "summary": {
            "eligible_abci_windows": len(raw_abci_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "original_raw_equal_bytes": tot_orig_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_gain_bytes,
            "placed_bin_bytes": len(placed_raw),
            "placed_bin_sha256": sha256_bytes(placed_raw),
            "rejected_bin_bytes": len(rejected_raw),
            "rejected_bin_sha256": sha256_bytes(rejected_raw),
            "accepted_by_rule": dict(sorted(rule_counts.items())),
            "rejected_by_rule": dict(sorted(rej_rule_counts.items())),
        },
        "negative_controls": {
            "shift_plus_8_tested": shift_tested,
            "shift_plus_8_rejected": shift_failed,
            "shift_plus_8_changed_bytes": shift_changed_bytes,
            "opcode_bitflip_tested": bitflip_tested,
            "opcode_bitflip_rejected": bitflip_failed,
            "reversibility_verified_windows": len(records),
            "honestly_rejected_trials": tot_rejected,
        },
        "records": records,
    }
    comp_bytes = archive_bytes(comparison)
    delta = {
        "batch": "RE-009-i3923-abci-relocations",
        "issue": 3923,
        "mode": "upsert_by_id",
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_raw),
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        },
        "windows": delta_windows,
    }
    return placed_raw, rejected_raw, comparison, delta


def stage_validate(root: Path, registry_path: Path, delta: dict) -> dict:
    base = bp.load_registry(root, registry_path)
    comps = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    by_id = {w["id"]: w for w in delta["windows"]}
    merged = copy.deepcopy(base)
    merged["evidence_sha256"].update(delta["evidence_sha256"])
    merged["windows"] = [by_id.get(w["id"], w) for w in base["windows"]]
    stage_dir = root / "work/i3923"
    stage_dir.mkdir(parents=True, exist_ok=True)
    tmp = stage_dir / "staged-bw-b3-check.json"
    tmp.write_text(json.dumps(merged), encoding="utf-8")
    try:
        cov = bp.load_coverage(root, tmp, comps)
        return cov["components"]["abci"]
    finally:
        tmp.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json, offline.log")
    ap.add_argument("--check", action="store_true", help="Rebuild and assert byte-for-byte identity with committed files")
    ap.add_argument("--delta-out", type=Path, help="Write upsert delta JSON to path")
    ap.add_argument("--stage-check", action="store_true", help="Run full staged byte_progress.load_coverage")
    args = ap.parse_args()

    reg_env = os.environ.get("HL_BYTE_WINDOWS_PATH")
    registry_path = Path(reg_env) if reg_env else (REPO_ROOT / "research/byte-windows.json")

    placed_raw, rejected_raw, comparison, delta = run_placement(REPO_ROOT, registry_path)
    comp_text = json.dumps(comparison, indent=2) + "\n"
    s = comparison["summary"]
    nc = comparison["negative_controls"]

    summary_line = (
        f"RE-009-i3923-abci-relocations: upgraded={s['upgraded_windows']}/{s['eligible_abci_windows']} "
        f"({s['upgraded_bytes']} B), full_raw_equal={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']} B), "
        f"accepted={s['accepted_relocations']}/{s['proposed_relocations']}, rejected={s['rejected_relocations']}, "
        f"raw_gain=+{s['raw_equal_gain_bytes']} B ({s['original_raw_equal_bytes']} -> {s['new_raw_equal_bytes']}), "
        f"shifts_rejected={nc['shift_plus_8_rejected']}/{nc['shift_plus_8_tested']}, "
        f"bitflips_rejected={nc['opcode_bitflip_rejected']}/{nc['opcode_bitflip_tested']}, "
        f"reversible={nc['reversibility_verified_windows']}/{s['upgraded_windows']}"
    )

    if args.write:
        delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = sha256_bytes(comp_text.encode())
        (PACKET_DIR / "placed.bin").write_bytes(placed_raw)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_raw)
        (PACKET_DIR / "comparison.json").write_text(comp_text, encoding="utf-8")
        log_lines = [
            f"target: {TARGET_REL} sha256={TARGET_SHA256} size={TARGET_SIZE}",
            f"python: {comparison['environment']['python']} capstone: {comparison['environment']['capstone']}",
            summary_line,
            f"accepted_by_rule: {json.dumps(s['accepted_by_rule'], sort_keys=True)}",
            f"rejected_by_rule: {json.dumps(s['rejected_by_rule'], sort_keys=True)}",
        ]
        (PACKET_DIR / "offline.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed_raw:
            raise SystemExit("CHECK FAIL: placed.bin differs from rebuilt output")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected_raw:
            raise SystemExit("CHECK FAIL: rejected.bin differs from rebuilt output")
        stored = (PACKET_DIR / "comparison.json").read_bytes()
        if stored not in (comp_text.encode(), archive_bytes(comparison)):
            raise SystemExit("CHECK FAIL: comparison.json differs from rebuilt output")
        print(f"CHECK PASS: {summary_line} (replay Python {platform.python_version()})")
    else:
        print(summary_line)

    if args.stage_check:
        abci_cov = stage_validate(REPO_ROOT, registry_path, delta)
        print(f"STAGED COVERAGE PASS: abci={json.dumps(abci_cov, sort_keys=True)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
