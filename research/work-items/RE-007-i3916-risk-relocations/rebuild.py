#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for node #115 `risk` first-party windows (Issue #3916).

Resolves PC32, PLT32, and GOTPCREL displacements across existing `risk` byte-windows from the
12 pinned first-party census packets using strictly independent evidence (never reading any
`risk` target `.text` displacements during prediction):
  1. Whole-description `.rodata` string matching for `Visitor::expecting` FDEs.
  2. `.rodata` 4-byte-aligned relative jump-table scanning using only unlinked compiler
     instruction boundaries and switch-bound immediates.
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` R_X86_64_RELATIVE entries
     from each visitor's recorded field/variant string list (and `src/node115-first-party-byte-census`
     schema lists for byte-census visitors).
  4. Unique `.rodata` literal lookup for `Serialize` `authenticated_strings` paired with exact
     unlinked `lea` + length immediate instructions.
  5. Strictly held-out non-`risk` (`component != "risk"`) witness windows from the same pinned
     census packets for shared runtime/serde/alloc/unwind/serialize helpers (`sdallocx`, `bcmp`,
     `from_utf8_lossy`, `_Unwind_Resume@plt`, `serde_json`/`rmp_serde` `unknown_field`/
     `unknown_variant` disambiguated by each helper's own `.rodata` diagnostic string, and
     unique `Serialize` GOT call contexts).

Every predicted destination vector is frozen before checking target `.text` bytes.
Any unverified or mismatched slot is reverted to its four unlinked compiler zero bytes
and kept in the surviving relocation mask.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import struct
import sys
from collections import defaultdict
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    _sys.path.append(str(_root / 'research/work-items/RE-001-node115-function-owners'))
    from moved import restore as _restore  # windows moved to other components since this packet was built
    _registry = _bp.load_registry(_root, reg_path)
    return {**_registry, "windows": _restore(_registry["windows"])}


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-007-i3916-risk-relocations"

# Pinned immutable historical census directories on main (keeps witness set & scanned window set
# invariant to future non-overlapping PRs across all components, including Batch 1 / Wave 2+).
ELIGIBLE_CENSUS_NAMES: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-byte-census",
        "RE-001-node115-first-party-debug-wave1-census",
        "RE-001-node115-first-party-serde-thinlto-census",
        "RE-001-node115-first-party-serde-wave2-census",
        "RE-001-node115-first-party-serde-wave3-census",
        "RE-001-node115-first-party-serde-wave4-census",
        "RE-001-node115-first-party-serialize-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-serialize-wave5-census",
        "RE-001-node115-first-party-ws-thinlto-wave1-census",
    }
)

# Schema field/variant lists directly from src/node115-first-party-byte-census/src/{lib.rs,enums_wave3.rs,fields_wave3.rs}.
KNOWN_RISK_VISITOR_META: dict[str, tuple[list[str], str]] = {
    "outcome-kind": (["StandaloneOutcome", "Question", "QuestionOutcome"], "variant"),
    "margin-mode": (["normal", "noCross", "strictIsolated"], "variant"),
    "borrow-lend-op": (["borrow", "supply", "repay", "withdraw"], "variant"),
    "borrow-lend-field": (["operation", "token", "amount"], "field"),
    "w3-enum-asset-trading-mode": (["disabled", "reduceOnly", "enabled"], "variant"),
    "w3-enum-oracle-source-kind": (["Oracle", "ReferenceOracle"], "variant"),
    "w3-enum-spot-px-kind": (["usdtUsdcPx", "nativePx"], "variant"),
    "w3-field-portfolio-margin-limits": (
        ["pmdl", "pmln", "pmbm", "ubgln", "ubglm", "ubuln", "ubulm"],
        "field",
    ),
    "w3-field-set-oracle-action": (
        ["pxs", "externalPerpPxs", "usdtUsdcPx", "nativePx"],
        "field",
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    rsec = secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        if (ri & 0xFFFFFFFF) == 8:
            rela[ro] = ra
    return blob, secs, rela


def build_dr_str_index(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> dict[int, tuple[int, bytes]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    entries: dict[int, tuple[int, bytes]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 80:
                s = blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln]
                entries[va] = (ptr, s)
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
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        return []
    n_arr = len(ro_arr)
    f_hi = func_start + len(src_bytes)
    # Primary pass: forward targets strictly after the lea displacement (eliminates false hits).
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


def unwrap_original_census_window(w: dict) -> dict:
    """Return the underlying unlinked census candidate (unwrapping any prior_candidate chain)."""
    cur = w
    while "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    tshift = text["offset"] - text["address"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = _load_sharded_registry(REPO_ROOT, registry_path)
    pinned = registry["evidence_sha256"]
    wins = registry["windows"]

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

    # Phase 1: Collect STRICTLY HELD-OUT non-risk witnesses (component != "risk") from pinned censuses
    nv_by_tmpl: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
    role_witnesses: dict[str, set[int]] = defaultdict(set)
    serde_err_candidates: dict[tuple[str, int], set[int]] = defaultdict(set)
    ser_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)

    for w in wins:
        if w["component"] == "risk" or w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        orig = unwrap_original_census_window(w)
        ev_path = orig.get("evidence", "")
        ev_name = ev_path.split("/")[-2] if "/" in ev_path else ""
        if ev_name not in ELIGIBLE_CENSUS_NAMES:
            continue
        rels = get_relocs(orig)
        if not rels or "source" not in orig or orig["source"].get("encoding") != "binary":
            continue

        s, e = w["start"], w["end"]
        src_b = load_bin_ev(orig["source"]["path"])
        so = orig["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[s + tshift : e + tshift]
        ri = region_idx(s)

        if "serde" in ev_name or ev_name == "RE-001-node115-first-party-byte-census":
            sig = (
                orig["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_by_tmpl[sig].append((w, orig))

        if (
            ev_name
            in (
                "RE-001-node115-first-party-byte-census",
                "RE-001-node115-first-party-serde-thinlto-census",
                "RE-001-node115-first-party-serde-wave2-census",
                "RE-001-node115-first-party-serde-wave3-census",
                "RE-001-node115-first-party-serde-wave4-census",
            )
            and s >= 0x2000000
        ):
            doc = load_json_ev(ev_path)
            owner = doc
            for k in orig["relocations"]["pointer"][:-1]:
                owner = owner[k]
            method = owner.get("method", "") if isinstance(owner, dict) else ""
            lbl = orig.get("label", w["label"])
            is_vb = "visit_bytes" in method or "visit_bytes" in lbl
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

        if "first-party-serialize" in ev_name:
            for idx, r in enumerate(rels):
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                    ser_got_ctx[(src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])].add(dest)

    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, ri), cands in sorted(serde_err_candidates.items()):
        by_kind: dict[str, set[int]] = defaultdict(set)
        for va in sorted(cands):
            kind = classify_serde_err_helper(blob, text, rodata, va)
            if kind:
                by_kind[kind].add(va)
        for kind, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, kind, ri)] = next(iter(vas))

    uniq_ser_got = {k: next(iter(v)) for k, v in ser_got_ctx.items() if len(v) == 1}

    # Phase 2: Freeze ALL predictions for eligible `risk` windows BEFORE reading any `risk` target `.text`
    raw_risk_windows: list[dict] = []
    for w in wins:
        if w["component"] != "risk":
            continue
        cur = dict(w)
        while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
            prior = cur["prior_candidate"]
            merged = {k: v for k, v in cur.items() if k != "prior_candidate"}
            merged.update(prior)
            cur = merged
        _ev_parts = cur.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name in ELIGIBLE_CENSUS_NAMES:
            raw_risk_windows.append(cur)

    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_risk_windows:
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

        # Rule A: Visitor::expecting whole-description .rodata literal
        if "expecting" in lbl and len(rels) == 1:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        # Rule B: Exact non-risk template peers (strictly for serde/byte-census visitors)
        if "expecting" not in lbl and ("serde" in ev_name or ev_name == "RE-001-node115-first-party-byte-census"):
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
        is_serde_vis = ev_name in (
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
            "RE-001-node115-first-party-serde-wave4-census",
        ) or (ev_name == "RE-001-node115-first-party-byte-census" and "expecting" not in lbl)

        if is_serde_vis:
            strs = owner.get("strings") if isinstance(owner, dict) else None
            err_kind: str | None = None
            if ev_name == "RE-001-node115-first-party-byte-census":
                for sub, (fl, ek) in KNOWN_RISK_VISITOR_META.items():
                    if sub in w["id"]:
                        strs = fl
                        err_kind = ek
                        break
            elif ev_name == "RE-001-node115-first-party-serde-wave2-census":
                fkind = owner.get("family_kind", "") if isinstance(owner, dict) else ""
                err_kind = "variant" if fkind == "enum" else "field"
            elif ev_name in (
                "RE-001-node115-first-party-serde-thinlto-census",
                "RE-001-node115-first-party-serde-wave3-census",
            ):
                fkind = owner.get("family_kind", "") if isinstance(owner, dict) else ""
                if strs != ["usdtUsdcPx", "nativePx"]:
                    err_kind = "variant" if fkind == "enum" else "field"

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
                        preds[idx] = (tabs[0], "dr_slice_table_uniq")
                    elif len(tabs) == 3:
                        preds[idx] = (tabs[ri], "dr_slice_table_reg3")
                elif (
                    role == "plt_call_other"
                    and err_kind
                    and idx >= 1
                    and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                ):
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, err_kind, ri) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, err_kind, ri)], "nv_serde_err")

        # Rule D: Jump tables, unique .rodata string literals & non-risk GOT witnesses in serialize-* windows
        if "first-party-serialize" in ev_name:
            auth_strs = owner.get("authenticated_strings", []) if isinstance(owner, dict) else []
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
                            preds[idx] = (ro_va0 + p, "rodata_serialize_literal")
                elif k == 9:
                    gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    if gkey in uniq_ser_got:
                        preds[idx] = (uniq_ser_got[gkey], "nv_serialize_got")
                elif role == "plt_unwind_resume" and len(role_witnesses.get("plt_unwind_resume", ())) == 1:
                    preds[idx] = (next(iter(role_witnesses["plt_unwind_resume"])), "nv_plt_unwind_resume")

        # Rule E: Shared runtime GOT/PLT witnesses in non-serialize windows
        if "first-party-serialize" not in ev_name:
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")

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
    rule_counts: dict[str, int] = {}

    for w in raw_risk_windows:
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
                    # +8-byte shift negative control
                    shift_tested += 1
                    s_enc = struct.pack("<i", (pred_va + 8) - (s + off + 4))
                    if s_enc != tbytes[off : off + 4]:
                        shift_failed += 1
                        shift_changed_bytes += sum(a != b for a, b in zip(s_enc, tbytes[off : off + 4]))
                else:
                    tot_rejected += 1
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

        # Verify via tools/byte_progress.compare
        orig_cmp = bp.compare(unlinked, tbytes, rels)
        new_cmp = bp.compare(placed_bytes, tbytes, surviving_relocs)
        if not new_cmp["relocation_qualified"]:
            raise ValueError(f"Placed body failed relocation_qualified check for {wid}")

        # 1-bit flip corruption control on first placed byte
        corrupt = bytearray(placed_bytes)
        corrupt[accepted_slots[0]["offset"]] ^= 0x01
        if bp.compare(bytes(corrupt), tbytes, surviving_relocs)["relocation_qualified"]:
            raise ValueError(f"1-bit corruption control did not fail for {wid}")

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)

        rej_entry = None
        if rejected_slots:
            rej_off = len(rejected_buf)
            rejected_buf.extend(bytes(trial))
            rej_entry = {
                "offset": rej_off,
                "length": n,
                "sha256": sha256_bytes(bytes(trial)),
                "trial_difference_offsets": [i for i, (a, b) in enumerate(zip(trial, tbytes)) if a != b],
            }

        is_full_raw = new_cmp["raw_equal"] and len(surviving_relocs) == 0
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_upgraded_bytes += n

        rec_idx = len(records)
        rec = {
            "id": wid,
            "label": w["label"],
            "component": "risk",
            "start": s,
            "end": e,
            "bytes": n,
            "target_body_sha256": w["target_body_sha256"],
            "source_offset": placed_off,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "prior_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
            "placed_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "raw_equal": is_full_raw,
            "placed_relocations": accepted_slots,
            "rejected_relocations": rejected_slots,
            "relocations": surviving_relocs,
            "rejected_trial": rej_entry,
        }
        records.append(rec)

        prior_copy = copy.deepcopy(w)
        upgraded_w = {
            "id": wid,
            "label": w["label"],
            "component": "risk",
            "target": "node115",
            "start": s,
            "end": e,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": placed_off,
                "length": n,
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": w["source_kind"],
            "boundary_basis": (
                f"{w['boundary_basis']}; {len(accepted_slots)}/{len(rels)} relocations placed via "
                f"{PACKET_REL}"
            ),
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": None
            if is_full_raw
            else {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            },
            "prior_candidate": prior_copy,
        }
        delta_windows.append(upgraded_w)

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)

    comparison = {
        "schema_version": 1,
        "work_item": "RE-007-i3916-risk-relocations",
        "issue": 3916,
        "component": "risk",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "environment": {
            "capstone": capstone.__version__,
            "machine": platform.machine(),
        },
        "witness_summary": {
            "eligible_censuses": sorted(ELIGIBLE_CENSUS_NAMES),
            "non_risk_global_roles": {k: [hex(x) for x in sorted(v)] for k, v in sorted(role_witnesses.items())},
            "non_risk_serde_error_helpers": {
                f"{u_fmt}:{kind}:reg{reg}": hex(va) for (u_fmt, kind, reg), va in sorted(serde_err_map.items())
            },
            "non_risk_serialize_got_contexts": len(uniq_ser_got),
            "non_risk_serialize_got_targets": sorted({hex(v) for v in uniq_ser_got.values()}),
        },
        "summary": {
            "total_eligible_risk_windows_scanned": len(raw_risk_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "prior_raw_equal_bytes": tot_orig_raw,
            "placed_raw_equal_bytes": tot_new_raw,
            "raw_equal_byte_gain": tot_gain_bytes,
            "placed_by_rule": dict(sorted(rule_counts.items())),
            "negative_controls": {
                "plus8_shift_tested": shift_tested,
                "plus8_shift_failed": shift_failed,
                "plus8_shift_changed_bytes": shift_changed_bytes,
                "one_bit_flip_tested": len(records),
                "one_bit_flip_failed": len(records),
                "reversibility_verified": len(records),
            },
        },
        "placed_bin_sha256": sha256_bytes(placed_final),
        "placed_bin_bytes": len(placed_final),
        "rejected_bin_sha256": sha256_bytes(rejected_final),
        "rejected_bin_bytes": len(rejected_final),
        "records": records,
    }

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "schema_version": 1,
        "issue": 3916,
        "packet": PACKET_REL,
        "target_sha256": TARGET_SHA256,
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_final),
        },
        "windows": delta_windows,
    }
    return placed_final, rejected_final, comparison, delta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--delta-out", type=Path, help="Write delta JSON for @git-sync")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts match deterministic rebuild")
    ap.add_argument("--registry", type=Path, default=REPO_ROOT / "research/byte-windows.json")
    args = ap.parse_args()

    placed, rejected, comp, delta = run_placement(REPO_ROOT, args.registry)
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")

    s = comp["summary"]
    print(
        f"RE-007-i3916-risk-relocations: upgraded={s['upgraded_windows']}/{s['total_eligible_risk_windows_scanned']} "
        f"full_raw={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']:,} B) "
        f"relocs={s['accepted_relocations']}/{s['proposed_relocations']} "
        f"(rejected={s['rejected_relocations']}) "
        f"raw_gain=+{s['raw_equal_byte_gain']:,} B "
        f"(+8 shift failed={s['negative_controls']['plus8_shift_failed']}/{s['negative_controls']['plus8_shift_tested']}, "
        f"1-bit failed={s['negative_controls']['one_bit_flip_failed']}/{s['negative_controls']['one_bit_flip_tested']})"
    )

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        print(
            f"Wrote placed.bin ({len(placed)} B), rejected.bin ({len(rejected)} B), "
            f"comparison.json ({len(comp_bytes)} B)"
        )

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote delta JSON: {args.delta_out} ({len(delta['windows'])} windows)")

    if args.check:
        for name, expected in (
            ("placed.bin", placed),
            ("rejected.bin", rejected),
            ("comparison.json", comp_bytes),
        ):
            actual = (PACKET_DIR / name).read_bytes()
            if actual != expected:
                raise SystemExit(f"FAIL: {name} differs from deterministic rebuild")
        print("CHECK PASS: all committed packet artifacts match deterministic rebuild byte-for-byte.")


if __name__ == "__main__":
    main()
