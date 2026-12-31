#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `vaults` first-party windows (Issue #3925).

Resolves PC32, PLT32, and GOTPCREL displacements across existing `vaults` byte-windows
using strictly independent evidence (never reading target `.text` displacements during
prediction):
  1. Whole-description `.rodata` string matching for `Visitor::expecting` FDEs
     (same discipline as RE-001-node115-visitor-diagnostics).
  2. `.rodata` 4-byte-aligned relative jump-table scanning using only unlinked compiler
     instruction boundaries and switch-bound immediates.
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` R_X86_64_RELATIVE entries
     from each visitor's recorded field/variant string list.
  4. Strictly held-out non-`vaults` witness windows in `research/byte-windows.json`
     (`component != "vaults"`) for shared runtime/serde/alloc/unwind/IndexMap helpers,
     with `unknown_field` vs `unknown_variant` disambiguated by the helper FDE's own
     `.rodata` diagnostic string.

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
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
import vaults_registry_i3925 as vreg
from elf_index import sections  # noqa: E402
sys.path.append(str(REPO_ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3925-vaults-relocations"
LATER_PACKET_RELS = (
    "research/work-items/RE-001-i3925-vaults-remaining-relocations/",
    "research/work-items/RE-001-i3925-sub-account-lookup-relocations/",
    "research/work-items/RE-001-i3925-vaults-debug-literals/",
    "research/work-items/RE-001-node115-operand-content-audit/",
    "research/work-items/RE-001-node115-five-expecting-texts/",
)
# Schema field/variant lists for the 13 `RE-001-node115-first-party-byte-census` vaults
# FieldVisitor/VariantVisitor windows (which share the same structs as serde-thinlto/wave2/wave3).
KNOWN_VAULT_VISITOR_STRINGS: dict[str, list[str]] = {
    "enum-vault-relationship": ["normal", "child", "parent"],
    "field-create-vault-action": ["name", "description", "initialUsd", "nonce", "maxUsdcFee"],
    "field-subaccount-spot-transfer": ["subAccountUser", "isDeposit", "token", "amount"],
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
    if src[prev_off - 3] == 0x48 and src[prev_off - 2] == 0x8D:
        reg = (src[prev_off - 1] >> 3) & 7
        if reg == 1:  # lea rcx, [rip+0] -> sret in rdi (rmp_serde::decode::Error)
            return "rmp"
        if reg == 2:  # lea rdx, [rip+0] -> pointer return in rax (serde_json::Error)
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


def load_original_vaults_window(w: dict) -> dict:
    """Return the underlying unlinked vaults window (unwrapping prior_candidate if already upgraded)."""
    cur = w
    while "prior_candidate" in cur and cur["evidence"].startswith((PACKET_REL + "/",) + LATER_PACKET_RELS):
        cur = cur["prior_candidate"]
    # The later ser5 placement keeps only the three replaced fields. A still later placement
    # (RE-010-i3925-vaults-typed-tracker-rmp) re-sources a ser5 window but keeps the ser5 evidence
    # and nests the whole ser5 record under prior_candidate, so unwrap every ser5 layer until the
    # census record is reached.
    while cur["evidence"].startswith("research/work-items/RE-001-i3925-vaults-ser5-relocations/"):
        prior = cur.get("prior_candidate")
        if not isinstance(prior, dict) or "evidence" not in prior:
            break
        cur = {**{k: v for k, v in cur.items() if k != "prior_candidate"}, **prior}
    return cur


# Census packets whose unlinked non-`vaults` windows are the Phase 1 witnesses.
WITNESS_CENSUS_PACKETS = (
    "RE-001-node115-first-party-byte-census",
    "RE-001-node115-first-party-serde-thinlto-census",
    "RE-001-node115-first-party-serde-wave2-census",
    "RE-001-node115-first-party-serde-wave3-census",
)


# Wave 1 serialized five census groups in source-record order. The remaining
# six groups contributed 16 scanned but unplaced rows. See census-order/.
WAVE1_CENSUSES = WITNESS_CENSUS_PACKETS + (
    "RE-001-node115-first-party-debug-wave1-census",
    "RE-001-node115-first-party-serialize-wave2-census",
    "RE-001-node115-first-party-serialize-wave3-census",
    "RE-001-node115-first-party-serialize-wave4-census",
    "RE-001-node115-first-party-serialize-wave5-census",
    "RE-001-node115-first-party-wave5-consolidation",
    "RE-001-node115-first-party-wave7-consolidation",
)


def wave1_windows(windows: list[dict]) -> list[dict]:
    """Reconstruct the original inputs independently of registry shard order."""
    rows = []
    for window in restore(windows):
        if window["component"] != "vaults":
            continue
        w = load_original_vaults_window(window)
        if w["evidence"].split("/")[-2] in WAVE1_CENSUSES:
            rows.append(w)

    def key(w):
        return WAVE1_CENSUSES.index(w["evidence"].split("/")[-2]), w["relocations"]["pointer"][1]

    rows.sort(key=key)
    inputs = [[w["id"], w["start"], w["end"], w["target_body_sha256"], w["source"],
               w["evidence"], w["relocations"]] for w in rows]
    raw = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
    if sha256_bytes(raw) != "5e2bd44c59c450417f84cff678bb16017f6e70022a6dfb25fa555c7aeb2416f1":
        raise ValueError("Wave 1 vaults census inputs or order changed")
    return rows


def load_census_witness(w: dict) -> dict:
    """Return the census record behind a non-`vaults` window that a later packet upgraded.

    Later packets (RE-007-alt-serde-visitor-links, RE-010-i3924-action-dispatch-peer-relocations,
    RE-012-i3927-node-runtime-peer-relocations, ...) replace a census window's evidence with their own and keep
    the census record under `prior_candidate`. The witness rules read that record's unlinked source and
    relocation list and take each destination from target `.text`, so an upgrade changes nothing they rely
    on; without this unwrap the upgrades silently removed witnesses (all region-0/1/2 `rmp_serde`
    `unknown_variant` ones). Fields a prior record omits (label, start, end, component) are the window's own.
    """

    def is_census(rec: dict) -> bool:
        ev = rec.get("evidence")
        return isinstance(ev, str) and ev.split("/")[-2] in WITNESS_CENSUS_PACKETS

    cur = w
    while not is_census(cur) and isinstance(cur.get("prior_candidate"), dict):
        cur = cur["prior_candidate"]
    if cur is w or not is_census(cur):
        return w
    return {**{k: w[k] for k in ("id", "label", "start", "end", "component") if k in w}, **cur}


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = vreg.load(registry_path)
    pinned = registry["evidence_sha256"]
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

    # Phase 1: Collect STRICTLY HELD-OUT non-vault witnesses (component != "vaults")
    nv_by_tmpl: dict[tuple, list[dict]] = {}
    role_witnesses: dict[str, set[int]] = {}
    serde_err_candidates: dict[tuple[str, int], set[int]] = {}
    indexmap_witness_slots: dict[str, set[int]] = {}

    for w in wins:
        w = load_census_witness(w)
        if w["component"] == "vaults" or w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        sig = (
            w["source"]["body_sha256"],
            tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
        )
        nv_by_tmpl.setdefault(sig, []).append(w)

        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name in WITNESS_CENSUS_PACKETS:
            if s < 0x2000000:
                continue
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

        # Held-out foundation IndexMap<[u8; 20], _>::get witnesses (0x4716be0, 0x4716cc0)
        if w["start"] in (0x4716BE0, 0x4716CC0):
            tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            # First PLT32 call is SipHash-1-3 20-byte key hasher; final GOTPCREL is slice index panic
            plt_calls = [r for r in rels if r.get("kind", r.get("type")) == 4]
            got_calls = [r for r in rels if r.get("kind", r.get("type")) == 9]
            if plt_calls:
                o0 = plt_calls[0]["offset"]
                indexmap_witness_slots.setdefault("siphash_user20", set()).add(
                    s + o0 + 4 + struct.unpack_from("<i", tbytes, o0)[0]
                )
            if got_calls:
                og = got_calls[-1]["offset"]
                indexmap_witness_slots.setdefault("slice_bounds_panic_got", set()).add(
                    s + og + 4 + struct.unpack_from("<i", tbytes, og)[0]
                )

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

    # Phase 2: Freeze ALL predictions for `vaults` windows BEFORE reading target `.text` displacements
    raw_vault_windows = wave1_windows(wins)
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_vault_windows:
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

        is_serde_vis = ev_name in (
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
        ) or (ev_name == "RE-001-node115-first-party-byte-census" and "expecting" not in lbl)

        # Rule A: Visitor::expecting whole-description .rodata literal
        if "expecting" in lbl and len(rels) == 1:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        # Rule D1: Exact non-vault template peers (excluding expecting which uses exact literal)
        if "expecting" not in lbl:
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

        # Rules B, C, D2: Serde field/variant visitors
        if is_serde_vis:
            strs = owner.get("strings")
            if not strs:
                for sub, fl in KNOWN_VAULT_VISITOR_STRINGS.items():
                    if sub in w["id"]:
                        strs = fl
                        break
            method = owner.get("method", "")
            fkind = owner.get("family_kind", "")
            is_enum = (fkind == "enum") or ("enum" in lbl.lower() or "variant" in lbl.lower())
            err_kind = "variant" if is_enum else "field"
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
                elif role == "pc32_data" and strs and idx + 1 < len(rels) and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 4:
                    tabs = find_slice_tables(str_entries, strs)
                    if len(tabs) == 1:
                        preds[idx] = (tabs[0], "dr_slice_table_uniq")
                    elif len(tabs) == 3:
                        preds[idx] = (tabs[reg], "dr_slice_table_reg3")
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, err_kind, reg) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, err_kind, reg)], "nv_serde_err")

        # Rule F: SubAccountTracker::master_lookup & is_sub_account IndexMap<[u8; 20], _> shared helpers
        if w["start"] in (0x366AF60, 0x366B040):
            plt_indices = [i for i, r in enumerate(rels) if r.get("kind", r.get("type")) == 4]
            got_indices = [i for i, r in enumerate(rels) if r.get("kind", r.get("type")) == 9]
            if plt_indices and len(indexmap_witness_slots.get("siphash_user20", ())) == 1:
                preds[plt_indices[0]] = (next(iter(indexmap_witness_slots["siphash_user20"])), "nv_indexmap_siphash")
            if got_indices and len(indexmap_witness_slots.get("slice_bounds_panic_got", ())) == 1:
                preds[got_indices[-1]] = (
                    next(iter(indexmap_witness_slots["slice_bounds_panic_got"])),
                    "nv_indexmap_panic_got",
                )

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

    for w in raw_vault_windows:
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
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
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
                        {"index": idx, "offset": off, "kind": k, "addend": r["addend"], "destination_va": pred_va, "rule": rule}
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
                        {"index": idx, "offset": off, "kind": k, "addend": r["addend"], "destination_va": pred_va, "rule": rule}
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
            "component": "vaults",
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
            "component": "vaults",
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
        "work_item": "RE-001-i3925-vaults-relocations",
        "issue": 3925,
        "component": "vaults",
        "target": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "environment": {
            "python": platform.python_version(),
            "capstone": capstone.__version__,
            "machine": platform.machine(),
        },
        "witness_summary": {
            "non_vault_global_roles": {k: [hex(x) for x in sorted(v)] for k, v in sorted(role_witnesses.items())},
            "non_vault_serde_error_helpers": {
                f"{u_fmt}:{kind}:reg{reg}": hex(va) for (u_fmt, kind, reg), va in sorted(serde_err_map.items())
            },
            "non_vault_indexmap_helpers": {
                k: [hex(x) for x in sorted(v)] for k, v in sorted(indexmap_witness_slots.items())
            },
        },
        "summary": {
            "total_vaults_windows_scanned": len(raw_vault_windows),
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
        "issue": 3925,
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
        f"RE-001-i3925-vaults-relocations: upgraded={s['upgraded_windows']}/{s['total_vaults_windows_scanned']} "
        f"full_raw={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']:,} B) "
        f"relocs={s['accepted_relocations']}/{s['proposed_relocations']} "
        f"raw_gain=+{s['raw_equal_byte_gain']:,} B "
        f"(+8 shift failed={s['negative_controls']['plus8_shift_failed']}/{s['negative_controls']['plus8_shift_tested']}, "
        f"1-bit failed={s['negative_controls']['one_bit_flip_failed']}/{s['negative_controls']['one_bit_flip_tested']})"
    )

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        print(f"Wrote placed.bin ({len(placed)} B), rejected.bin ({len(rejected)} B), comparison.json ({len(comp_bytes)} B)")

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
