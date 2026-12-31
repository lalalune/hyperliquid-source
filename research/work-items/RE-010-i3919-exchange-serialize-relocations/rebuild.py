#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `exchange` uncovered `serialize-*` windows (Issue #3919).

Strictly disjoint from `RE-010-i3919-exchange-remaining-relocations` (excludes every window ID already covered by `RE-010-i3919-exchange-remaining-relocations`).
Uses purely independent ELF `.dynsym`/`.rela.dyn` `.got` inversions, `.rodata` jump-table &
singleton literal scanning, and strictly held-out non-`exchange` (`component != "exchange"`) witnesses
for CGU-banded `RawVecInner::do_reserve_and_handle`, `rmp::encode::str::write_str`, and
`format_escaped_str_contents`. Never reads target `exchange` `.text` during prediction.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

sys.path.append(str(REPO_ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  (windows moved to other owners since this packet was built)

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
COMPONENT = "exchange"
ISSUE = 3919
PACKET_NAME = "RE-010-i3919-exchange-serialize-relocations"
PACKET_REL = f"research/work-items/{PACKET_NAME}"
EXCLUDED_PACKET_REL = "research/work-items/RE-010-i3919-exchange-remaining-relocations"

ELIGIBLE_CENSUSES = {
    "RE-001-node115-first-party-serialize-census",
    "RE-001-node115-first-party-serialize-wave2-census",
    "RE-001-node115-first-party-serialize-wave3-census",
    "RE-001-node115-first-party-serialize-wave4-census",
    "RE-001-node115-first-party-serialize-wave5-census",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cgu4_band(va: int) -> int | None:
    if 0x2300000 <= va < 0x2EC0000:
        return 0
    if 0x2EC0000 <= va < 0x3500000:
        return 1
    if 0x3500000 <= va < 0x4700000:
        return 2
    if 0x4B00000 <= va < 0x6400000:
        return 3
    return None


def region3(va: int) -> int:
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
        elif rtype == 6:
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.find(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(ro)
    return blob, secs, rela, glob_dat


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
    expected_count: int | None,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    table_len = expected_count if expected_count and 2 <= expected_count <= 64 else None
    if table_len is None:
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


def find_unique_rodata_bytes(ro_bytes: bytes, ro_va0: int, needle: bytes) -> int | None:
    if len(needle) < 4:
        return None
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_va0 + idx)
        if len(hits) > 1:
            return None
        pos = idx + 1
    return hits[0] if len(hits) == 1 else None


def load_original_window(w: dict) -> dict:
    cur = w
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        pc = cur["prior_candidate"]
        cur = {**cur, **pc}
        if "prior_candidate" not in pc:
            cur.pop("prior_candidate", None)
    return cur


def is_format_escaped_str_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    return src[off + 4 : off + 11] == b"\x48\x8b\x73\x10\x48\x39\x33"


def is_do_reserve_call_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    if is_format_escaped_str_unlinked(src, rels, idx):
        return False
    post = src[off + 4 : off + 10]
    if post.startswith((b"\x48\x85\xc0", b"\x80\x7c\x24", b"\x48\x83\xf8\x02", b"\x31\xc0")):
        return False
    if post[:4] in (
        b"\x48\x8b\x73\x10",
        b"\x4c\x8b\x73\x10",
        b"\x4c\x8b\x63\x10",
        b"\x48\x89\xda\x4c",
        b"\x4c\x89\xfe\x49",
        b"\x4c\x89\xe7\x49",
        b"\x49\x8b\x0e\x49",
        b"\x49\x8b\x46\x08",
        b"\x49\x8b\x77\x10",
    ):
        return True
    return False


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela, glob_dat = parse_target(root)
    text, rodata, got = secs[".text"], secs[".rodata"], secs[".got"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    excluded_doc = json.loads((root / EXCLUDED_PACKET_REL / "comparison.json").read_text(encoding="utf-8"))
    excluded_ids = {r.get("id") or r.get("window_id") for r in excluded_doc.get("records", [])}

    registry = bp.load_registry(root, registry_path.resolve().relative_to(root.resolve()).as_posix())
    pinned = registry["evidence_sha256"]
    # Replay later owner moves (e.g. the risk -> exchange BoleRateCurve serializers, the exchange ->
    # l1-shared AgentTracker serializers) with the owners this packet was built with; the delta keeps
    # each window's live component, dependency tag and label.
    live_by_id = {w["id"]: w for w in registry["windows"]}
    wins = restore(registry["windows"])

    got_lo, got_hi = got["address"], got["address"] + got["size"]
    target_to_got: dict[int, list[int]] = {}
    for gva, dest in rela.items():
        if got_lo <= gva < got_hi:
            target_to_got.setdefault(dest, []).append(gva)

    def unique_dep_got(label_sub: str) -> int:
        fdes = sorted({w["start"] for w in wins if w.get("dependency") and label_sub in w.get("label", "")})
        if len(fdes) != 1:
            raise ValueError(f"Expected 1 dep window for {label_sub!r}, got {fdes}")
        gots = target_to_got.get(fdes[0], [])
        if len(gots) != 1:
            raise ValueError(f"Expected 1 .got slot for {label_sub!r} ({fdes[0]:#x}), got {gots}")
        return gots[0]

    assert len(glob_dat.get("memcpy", [])) == 1
    elf_got_memcpy = glob_dat["memcpy"][0]
    elf_got_json_syntax = unique_dep_got("10serde_json5error5Error6syntax")
    elf_got_panic = unique_dep_got("4core9panicking5panic")
    elf_got_add_overflow = unique_dep_got("4core3num14overflow_panic3add")
    elf_got_sub_overflow = unique_dep_got("panic_const_sub_overflow")

    reserve_fdes = {w["start"] for w in wins if "do_reserve_and_handle" in w.get("label", "")}
    write_str_fdes = {w["start"] for w in wins if "rmp6encode3str9write_str" in w.get("label", "")}
    fmt_esc_fdes = {w["start"] for w in wins if "format_escaped_str_contents" in w.get("label", "")}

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

    # Phase 1: Strictly held-out non-COMPONENT serialize witnesses
    reserve_by_band: dict[int, set[int]] = {}
    write_str_by_reg: dict[int, set[int]] = {}
    write_str_alt_by_reg: dict[int, set[int]] = {}
    fmt_esc_by_band: dict[int, set[int]] = {}

    for raw_w in wins:
        if raw_w["component"] == COMPONENT or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        w = load_original_window(raw_w)
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name not in ELIGIBLE_CENSUSES:
            continue
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        b4 = cgu4_band(s)
        r3 = region3(s)
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k != 4:
                continue
            dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
            if dest in reserve_fdes and b4 is not None:
                reserve_by_band.setdefault(b4, set()).add(dest)
            if dest in write_str_fdes and off >= 4 and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                if src[off - 4 : off] == b"\x48\x89\xc7\xe8":
                    write_str_by_reg.setdefault(r3, set()).add(dest)
                elif off >= 6 and src[off - 6 : off - 5] == b"\xba":
                    write_str_alt_by_reg.setdefault(r3, set()).add(dest)
            if dest in fmt_esc_fdes and b4 is not None and is_format_escaped_str_unlinked(src, rels, idx):
                fmt_esc_by_band.setdefault(b4, set()).add(dest)

    # Phase 2: Freeze predictions for uncovered COMPONENT serialize windows
    raw_ser_windows = [
        load_original_window(w)
        for w in wins
        if w["component"] == COMPONENT
        and not w.get("dependency")
        and w["id"] not in excluded_ids
        and load_original_window(w)["evidence"].split("/")[-2] in ELIGIBLE_CENSUSES
    ]
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_ser_windows:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        doc = load_json_ev(w["relocations"]["path"])
        owner = doc
        for k in w["relocations"]["pointer"][:-1]:
            owner = owner[k]

        b4 = cgu4_band(s)
        r3 = region3(s)
        expected_count = owner.get("expected_count") if isinstance(owner, dict) else None
        auth_strs = list(owner.get("authenticated_strings", [])) if isinstance(owner, dict) else []
        uniq_by_len: dict[int, list[tuple[str, int]]] = {}
        for st in set(auth_strs):
            sb = st.encode("utf-8")
            va = find_unique_rodata_bytes(ro_bytes, ro_va0, sb)
            if va is not None:
                uniq_by_len.setdefault(len(sb), []).append((st, va))

        preds: dict[int, tuple[int, str]] = {}
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k == 9:
                if off >= 3 and src[off - 3 : off] == b"\x48\x8b\x2d":
                    preds[idx] = (elf_got_memcpy, "elf_glob_dat_memcpy")
                elif off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
                    preds[idx] = (elf_got_json_syntax, "elf_got_json_syntax")
                elif off >= 2 and src[off - 2 : off] == b"\xff\x15":
                    post = src[off + 4 : off + 8]
                    if post == b"\xba\x02\x00\x00":
                        preds[idx] = (elf_got_panic, "elf_got_panic")
                    elif post == b"\x48\x8d\x3d\x00":
                        preds[idx] = (elf_got_add_overflow, "elf_got_add_overflow")
                    elif off + 4 == len(src):
                        if (
                            idx >= 2
                            and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                            and rels[idx - 2].get("kind", rels[idx - 2].get("type")) == 9
                            and rels[idx - 2]["offset"] + 7 == rels[idx - 1]["offset"]
                        ):
                            preds[idx] = (elf_got_sub_overflow, "elf_got_sub_overflow")
                        else:
                            preds[idx] = (elf_got_add_overflow, "elf_got_add_overflow")
            elif k == 2:
                win = src[off + 4 : off + 24]
                if any(p in win for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off, expected_count)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif off >= 3 and src[off - 3 : off] == b"\x48\x8d\x35":
                    tail = src[off + 4 : off + 20]
                    slen = None
                    if len(tail) >= 5 and tail[0] == 0xBA:
                        slen = struct.unpack_from("<I", tail, 1)[0]
                    elif len(tail) >= 8 and tail[:3] == b"\x48\x89\xd7" and tail[3] == 0xBA:
                        slen = struct.unpack_from("<I", tail, 4)[0]
                    elif len(tail) >= 10 and tail[:5] == b"\x48\x8d\x7c\x24\x08" and tail[5] == 0xBA:
                        slen = struct.unpack_from("<I", tail, 6)[0]
                    if slen is not None:
                        same_len = [s_ for s_ in auth_strs if len(s_.encode("utf-8")) == slen]
                        if len(same_len) == 1 and len(uniq_by_len.get(slen, [])) == 1:
                            preds[idx] = (uniq_by_len[slen][0][1], "rodata_auth_str_uniq")
            elif k == 4:
                if off >= 4 and src[off - 4 : off] == b"\x48\x89\xc7\xe8" and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                    if len(write_str_by_reg.get(r3, ())) == 1:
                        preds[idx] = (next(iter(write_str_by_reg[r3])), "nv_rmp_write_str")
                elif off >= 6 and src[off - 6 : off - 5] == b"\xba" and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                    if len(write_str_alt_by_reg.get(r3, ())) == 1:
                        preds[idx] = (next(iter(write_str_alt_by_reg[r3])), "nv_rmp_write_str_alt")
                elif is_format_escaped_str_unlinked(src, rels, idx):
                    if b4 is not None and len(fmt_esc_by_band.get(b4, ())) == 1:
                        preds[idx] = (next(iter(fmt_esc_by_band[b4])), "nv_format_escaped_str")
                elif is_do_reserve_call_unlinked(src, rels, idx):
                    if b4 is not None and len(reserve_by_band.get(b4, ())) == 1:
                        preds[idx] = (next(iter(reserve_by_band[b4])), "nv_do_reserve_and_handle")

        if preds:
            frozen_predictions[w["id"]] = preds

    # Phase 3: Evaluate frozen predictions against target `.text` + negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = tot_accepted = tot_rejected = 0
    tot_gain_bytes = tot_orig_raw = tot_new_raw = tot_upgraded_bytes = 0
    full_raw_count = full_raw_bytes = 0
    shift_tested = shift_failed = jt_shift_tested = jt_shift_failed = 0
    rule_counts: Counter = Counter()

    for w in raw_ser_windows:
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
                shift_tested += 1
                if struct.pack("<i", (dest + 8) + addend - (s + off)) == target_bytes[off : off + 4]:
                    raise AssertionError(f"+8 shift matched at {wid} off={off}")
                shift_failed += 1
                if rule == "rodata_jtable":
                    jt_shift_tested += 1
                    if struct.pack("<i", (dest + 4) + addend - (s + off)) == target_bytes[off : off + 4]:
                        raise AssertionError(f"+4 JT shift matched at {wid} off={off}")
                    jt_shift_failed += 1
                placed[off : off + 4] = patch
                tot_accepted += 1
                rule_counts[rule] += 1
                accepted_list.append(
                    {
                        "reloc_index": idx,
                        "offset": off,
                        "kind": k,
                        "target_va": hex(dest),
                        "displacement": disp,
                        "rule": rule,
                    }
                )
            else:
                tot_rejected += 1
                surviving_relocs.append(r)
                rejected_list.append(
                    {
                        "reloc_index": idx,
                        "offset": off,
                        "kind": k,
                        "predicted_va": hex(dest),
                        "rule": rule,
                    }
                )

        if not accepted_list:
            rejected_buf.extend(orig_src)
            continue

        placed_bytes = bytes(placed)
        orig_cmp = bp.compare(target_bytes, orig_src, rels)
        new_cmp = bp.compare(target_bytes, placed_bytes, surviving_relocs)
        if not new_cmp["relocation_qualified"] or len(new_cmp["non_relocation_difference_offsets"]) != 0:
            raise ValueError(f"Placed window {wid} failed compare: {new_cmp}")

        surv_mask: set[int] = set()
        for sr in surviving_relocs:
            for j in range(sr["offset"], sr["offset"] + 4):
                surv_mask.add(j)
        flip_pos = next(i for i in range(n) if i not in surv_mask)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 0x01
        fcmp = bp.compare(target_bytes, bytes(flipped), surviving_relocs)
        if len(fcmp["non_relocation_difference_offsets"]) == 0:
            raise ValueError(f"1-bit flip control failed on {wid}")

        reverted = bytearray(placed_bytes)
        for acc in accepted_list:
            off = acc["offset"]
            reverted[off : off + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(reverted)) != w["source"]["body_sha256"]:
            raise ValueError(f"Reversibility failed on {wid}")

        bin_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        tot_upgraded_bytes += n
        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        is_full_raw = len(surviving_relocs) == 0 and new_cmp["raw_equal_bytes"] == n
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        rec_idx = len(records)
        records.append(
            {
                "id": wid,
                "label": w["label"],
                "start": s,
                "end": e,
                "size": n,
                "prior_evidence": w["evidence"],
                "placed_offset": bin_off,
                "placed_sha256": sha256_bytes(placed_bytes),
                "prior_body_sha256": w["source"]["body_sha256"],
                "target_body_sha256": w["target_body_sha256"],
                "prior_reloc_count": len(rels),
                "placed_reloc_count": len(accepted_list),
                "surviving_reloc_count": len(surviving_relocs),
                "prior_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
                "placed_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "full_raw_equal": is_full_raw,
                "accepted": accepted_list,
                "rejected": rejected_list,
                "surviving_relocations": surviving_relocs,
            }
        )

        new_w = copy.deepcopy(w)
        new_w["prior_candidate"] = copy.deepcopy(w)
        live = live_by_id[w["id"]]
        new_w["component"] = live["component"]
        new_w["label"] = live["label"]
        new_w.pop("dependency", None)
        if live.get("dependency"):
            new_w["dependency"] = live["dependency"]
        new_w["evidence"] = f"{PACKET_REL}/comparison.json"
        new_w["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": bin_off,
            "body_sha256": sha256_bytes(placed_bytes),
        }
        if surviving_relocs:
            new_w["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "surviving_relocations"],
            }
        else:
            new_w.pop("relocations", None)
        delta_windows.append(new_w)

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "work_item": PACKET_NAME,
        "issue": ISSUE,
        "component": COMPONENT,
        "disjoint_from": EXCLUDED_PACKET_REL,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "environment": {"deterministic_schema": "no-host-runtime-version-fields", "arch": "x86_64"},
        "witness_summary": {
            "eligible_censuses": sorted(ELIGIBLE_CENSUSES),
            "elf_got_memcpy": hex(elf_got_memcpy),
            "elf_got_json_syntax": hex(elf_got_json_syntax),
            "elf_got_panic": hex(elf_got_panic),
            "elf_got_add_overflow": hex(elf_got_add_overflow),
            "elf_got_sub_overflow": hex(elf_got_sub_overflow),
            "reserve_by_band": {str(k): [hex(x) for x in sorted(v)] for k, v in sorted(reserve_by_band.items())},
            "write_str_by_reg": {str(k): [hex(x) for x in sorted(v)] for k, v in sorted(write_str_by_reg.items())},
            "write_str_alt_by_reg": {str(k): [hex(x) for x in sorted(v)] for k, v in sorted(write_str_alt_by_reg.items())},
            "fmt_esc_by_band": {str(k): [hex(x) for x in sorted(v)] for k, v in sorted(fmt_esc_by_band.items())},
        },
        "summary": {
            "total_eligible_uncovered_windows_scanned": len(raw_ser_windows),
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
                "plus4_jt_shift_tested": jt_shift_tested,
                "plus4_jt_shift_failed": jt_shift_failed,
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
        "issue": ISSUE,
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
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--registry", type=Path, default=REPO_ROOT / "research/byte-windows.json")
    args = ap.parse_args()
    placed, rejected, comp, _ = run_placement(REPO_ROOT, args.registry)
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")
    s = comp["summary"]
    print(
        f"{PACKET_NAME}: upgraded={s['upgraded_windows']}/{s['total_eligible_uncovered_windows_scanned']} "
        f"({s['upgraded_bytes']:,} B) full_raw={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']:,} B) "
        f"relocs={s['accepted_relocations']}/{s['proposed_relocations']} (rej={s['rejected_relocations']}) "
        f"raw_gain=+{s['raw_equal_byte_gain']:,} B rules={s['placed_by_rule']}"
    )
    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.check:
        for name, expected in (("placed.bin", placed), ("rejected.bin", rejected), ("comparison.json", comp_bytes)):
            if (PACKET_DIR / name).read_bytes() != expected:
                raise SystemExit(f"FAIL: {name} mismatch")
        print(f"CHECK PASS: {PACKET_NAME}")


if __name__ == "__main__":
    main()
