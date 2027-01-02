#!/usr/bin/env python3
"""Zero-peeking relocation placement for the remaining 20 masked node #115 `vaults` windows (Issue #3925).

Strictly disjoint from pending Batch 2 (`RE-001-i3925-vaults-action-and-subaccount-serialize`,
22 new `node115-fp-i3925-vaults-ser-*` windows). Covers the 20 remaining masked pre-Batch-2
first-party `vaults` windows on `main`:
  - 4 partially placed `w3-field-*-json` windows (finishing the last `unknown_field` reloc ->
    4 newly 100% raw-equal `vaults` FDEs, `relocations: null`)
  - 2 `w5-vaults` `Debug::fmt` windows (`UserState::fmt`, `Ownership::fmt`)
  - 2 `w7-vaults` `SubAccountTracker` lookup windows (`master_lookup`, `is_sub_account`)
  - 12 `ser2`/`ser3`/`ser4`/`ser5` `vaults` `Serialize` windows

All destination predictions are frozen in Phase 2 BEFORE reading any target `vaults` `.text`
displacement bytes:
  1. Pure ELF `.dynsym` (`memcpy` GLOB_DAT) and `.rela.dyn` `.got` inversions against matched
     non-`vaults` sysroot/vendor windows (`serde_json::Error::syntax`, `core::panicking::panic`,
     `core::num::overflow_panic::add`, `core::panicking::panic_const_sub_overflow`,
     `core::panicking::panic_bounds_check`, `core::fmt::Formatter::debug_struct_fields_finish`,
     `core::fmt::Formatter::write_str`).
  2. Held-out non-`vaults` crate-banded witnesses (`component != "vaults"`):
     - `nv_w3_unknown_field` (`w3-field-*-json` `serde_json::Error::unknown_field`, confirmed
       by the callee's own `.rodata` `"unknown field "` string)
     - `nv_do_reserve_and_handle` (`alloc::raw_vec::RawVecInner::do_reserve_and_handle`)
     - `nv_serialize_key` (`serde_json::ser::Compound::serialize_key` in `ser3`)
     - `nv_rmp_write_map_len`, `nv_rmp_write_array_len`, `nv_rmp_write_str` (`ser5` RMP helpers)
     - `nv_ser_compound_end` (`serde_json::ser::Compound::end` in `ser4` API band)
  3. Blind unique `.rodata` string matching (`count == 1` across the entire `.rodata` section)
     matching exact unlinked `mov edx, len` / `mov r8d, len` / `mov r9d, len` immediates.
  4. Pure `.rela.dyn` `.data.rel.ro` `core::panic::Location` inversion for unique
     `l1/src/sub_account.rs` `panic_bounds_check` location (if singleton in `.rela.dyn`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
import vaults_registry_i3925 as vreg
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3925-vaults-remaining-relocations"
LATER_PACKET_EVIDENCE = "research/work-items/RE-001-i3925-sub-account-lookup-relocations/comparison.json"
DEBUG_LITERALS_EVIDENCE = "research/work-items/RE-001-i3925-vaults-debug-literals/comparison.json"

# Exact 20 remaining pre-Batch-2 masked vaults windows on main (after Batch 1 `3b1c4fc0b`).
TARGET_WINDOW_IDS = [
    "node115-fp-w3-field-create-vault-action-json-2881200",
    "node115-fp-w3-field-create-vault-action-json-4691380",
    "node115-fp-w3-field-subaccount-spot-transfer-json-288dc50",
    "node115-fp-w3-field-subaccount-spot-transfer-json-4698010",
    "node115-fp-w5-vaults-44dbab0",
    "node115-fp-w5-vaults-44e5c60",
    "node115-fp-w7-vaults-366af60",
    "node115-fp-w7-vaults-366b040",
    "node115-fp-ser2-vaults-2ed8510",
    "node115-fp-ser2-vaults-366bd60",
    "node115-fp-ser3-vaults-274c490",
    "node115-fp-ser3-vaults-2bc6fd0",
    "node115-fp-ser3-vaults-44a3bd0",
    "node115-fp-ser3-vaults-4d6e850",
    "node115-fp-ser3-vaults-54a1170",
    "node115-fp-ser4-vaults-2ed7b10",
    "node115-fp-ser4-vaults-2f135d0",
    "node115-fp-ser5-vaults-274c780",
    "node115-fp-ser5-vaults-366bfa0",
    "node115-fp-ser5-vaults-4d6e720",
]

# Known domain field / Debug string literals for these windows (checked strictly for count==1 in .rodata)
CANDIDATE_RODATA_STRINGS = [
    b"vault_entry_time",
    b"last_deposit_time",
    b"ownership",
    b"net_ledger_change",
    b"})]",
    b"lockedUntilTimestamp",
    b"max_n_depositors",
    b"isClosed",
    b"createTimeMillis",
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_json_retry(path: Path) -> dict:
    for _ in range(10):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            time.sleep(0.3)
    return json.loads(path.read_text(encoding="utf-8"))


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


def resolve_relocs(root: Path, rel_spec) -> list[dict]:
    if rel_spec is None:
        return []
    if isinstance(rel_spec, list):
        return copy.deepcopy(rel_spec)
    doc = load_json_retry(root / rel_spec["path"])
    cur = doc
    for k in rel_spec["pointer"]:
        cur = cur[k]
    return copy.deepcopy(cur)


def read_window_source(root: Path, w: dict) -> bytes:
    src = w["source"]
    p = root / src["path"]
    if src["encoding"] == "binary":
        data = p.read_bytes()
        off = src.get("offset", 0)
        ln = w["end"] - w["start"]
        return data[off : off + ln]
    if src["encoding"] == "hex":
        return bytes.fromhex(p.read_text().strip())
    raise ValueError(f"Unsupported encoding: {src['encoding']}")


def parse_target_elf(root: Path):
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target hl-node #115 digest/size mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela_rel: dict[int, int] = {}
    glob_dat: dict[str, list[int]] = {}
    dynsym, dynstr, rsec = secs[".dynsym"], secs[".dynstr"], secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        rtype = ri & 0xFFFFFFFF
        if rtype == 8:
            rela_rel[ro] = ra
        elif rtype == 6:
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.find(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(ro)
    return blob, secs, rela_rel, glob_dat


def build_phase2_oracles(root: Path, blob: bytes, secs: dict, rela_rel: dict[int, int], glob_dat: dict[str, list[int]], reg: dict):
    """Build strictly non-vaults and pure-ELF oracles BEFORE touching any target vaults .text bytes."""
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]
    ro = secs[".rodata"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]
    ro_bytes = blob[ro_off : ro_off + ro_sz]
    got = secs[".got"]
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    dr = secs[".data.rel.ro"]
    dr_lo, dr_hi = dr["address"], dr["address"] + dr["size"]

    # 1. Pure ELF .got inversions from matched NON-VAULTS windows + GLOB_DAT
    got_by_target: dict[int, list[int]] = {}
    for gva, dst in rela_rel.items():
        if got_lo <= gva < got_hi:
            got_by_target.setdefault(dst, []).append(gva)

    got_slots: dict[str, int] = {}
    if len(glob_dat.get("memcpy", [])) == 1:
        got_slots["memcpy"] = glob_dat["memcpy"][0]

    # Identify unique non-vaults runtime symbols in .got via registry labels
    got_queries = {
        "serde_json_syntax": lambda lbl: "serde_json" in lbl and "Error" in lbl and "syntax" in lbl,
        "panic_fmt": lambda lbl: "4core9panicking5panic" in lbl or ("core::panicking::panic" in lbl and "bounds" not in lbl and "const" not in lbl and "fmt" not in lbl and "explicit" not in lbl and "nounwind" not in lbl),
        "panic_const_add": lambda lbl: "overflow_panic3add" in lbl or "panic_const_add_overflow" in lbl,
        "panic_const_sub": lambda lbl: "overflow_panic3sub" in lbl or "panic_const_sub_overflow" in lbl,
        "panic_bounds_check": lambda lbl: "panic_bounds_check" in lbl,
        "debug_struct_fields_finish": lambda lbl: "debug_struct_field4_finish" in lbl,
        "fmt_write_str": lambda lbl: lbl == "DebugStruct field",
    }
    for key, pred in got_queries.items():
        hits = set()
        for w in reg["windows"]:
            if w["component"] == "vaults":
                continue
            lbl = w.get("label", "")
            if pred(lbl) and w["start"] in got_by_target:
                for gva in got_by_target[w["start"]]:
                    hits.add(gva)
        if len(hits) == 1:
            got_slots[key] = next(iter(hits))

    # Also resolve GOT slots from strictly held-out non-vaults serialize/debug/lookup peers where pattern is unique!
    def collect_nv_call_witness(filter_fn, slot_pred):
        by_band: dict[int, Counter] = {}
        for w in reg["windows"]:
            if w["component"] == "vaults":
                continue
            if not filter_fn(w):
                continue
            rels = resolve_relocs(root, w.get("relocations"))
            if not rels:
                continue
            s, e = w["start"], w["end"]
            tbytes = blob[toff + s - tva : toff + e - tva]
            sbytes = read_window_source(root, w)
            for r in rels:
                off = r["offset"]
                if not slot_pred(sbytes, r, off):
                    continue
                disp = struct.unpack_from("<i", tbytes, off)[0]
                dst = s + off + 4 + disp
                b = region3(s)
                by_band.setdefault(b, Counter())[dst] += 1
        return by_band

    # Witness A: w3-field-*-json unknown_field (held-out non-vaults w3-field-*-json windows)
    nv_unknown_field: dict[int, int] = {}
    by_b_uf: dict[int, Counter] = {}
    for w in reg["windows"]:
        if w["component"] == "vaults":
            continue
        wid = w["id"]
        if not (wid.startswith("node115-fp-w3-field-") and "-json-" in wid):
            continue
        s, e = w["start"], w["end"]
        tbytes = blob[toff + s - tva : toff + e - tva]
        rels = resolve_relocs(root, w.get("relocations"))
        if not rels and "prior_candidate" in w:
            rels = resolve_relocs(root, w["prior_candidate"].get("relocations"))
        e8_rels = [r for r in rels if r["kind"] == 4 and r["offset"] >= 1 and tbytes[r["offset"] - 1] == 0xE8]
        if e8_rels:
            # The last E8 call in every w3-field-*-json visit_str is serde_json::Error::unknown_field
            off = e8_rels[-1]["offset"]
            disp = struct.unpack_from("<i", tbytes, off)[0]
            dst = s + off + 4 + disp
            by_b_uf.setdefault(region3(s), Counter())[dst] += 1
    for b, cnt in by_b_uf.items():
        if len(cnt) == 1:
            nv_unknown_field[b] = next(iter(cnt))

    # Witness B: held-out non-vaults 4-band RawVecInner::do_reserve_and_handle
    # Recognizable unlinked sequence before `call rel32`: `mov edx/esi/ecx/r8d, 1; ...` or `mov esi, r...; mov edx, 1; mov ecx, 1; mov r8d, 1; mov rdi, ...; call`
    nv_reserve_4b: dict[int, int] = {}
    by_4b_res: dict[int, Counter] = {}
    # Also collect unique GOT slots from held-out non-vaults serialize windows (`syntax`, `panic_fmt`, `add_overflow`, `sub_overflow`, `memcpy`)
    nv_got_syntax: Counter = Counter()
    nv_got_panic_add: Counter = Counter()
    nv_got_panic_sub: Counter = Counter()
    nv_got_panic_fmt: Counter = Counter()
    nv_got_memcpy: Counter = Counter()

    for w in reg["windows"]:
        if w["component"] == "vaults":
            continue
        wid = w["id"]
        if not any(tag in wid for tag in ("-fp-ser2-", "-fp-ser3-", "-fp-ser4-", "-fp-ser5-")):
            continue
        rels = resolve_relocs(root, w.get("relocations"))
        if not rels:
            continue
        s, e = w["start"], w["end"]
        sbytes = read_window_source(root, w)
        tbytes = blob[toff + s - tva : toff + e - tva]
        b4 = cgu4_band(s)
        for r in rels:
            off = r["offset"]
            disp = struct.unpack_from("<i", tbytes, off)[0]
            dst = s + off + 4 + disp
            # Check GOT slots by exact unlinked instruction context
            if r["kind"] in (9, 41, 42) and got_lo <= dst < got_hi:
                ctx = sbytes[max(0, off - 12) : off]
                if ctx.endswith(b"\x31\xf6\x31\xd2\xff\x15") or ctx.endswith(b"\x31\xd2\xff\x15"):
                    # xor esi, esi; xor edx, edx; call [rip+0] -> serde_json::Error::syntax
                    if b"\x31\xf6" in ctx and b"\x31\xd2" in ctx:
                        nv_got_syntax[dst] += 1
                elif ctx.endswith(b"\x48\x8b\x2d") or ctx.endswith(b"\x4c\x8b\x2d") or ctx.endswith(b"\x48\x8b\x35"):
                    # mov rbp/r13/rsi, [rip+0] inside pretty indent loop -> memcpy@GOT
                    if dst in glob_dat.get("memcpy", []):
                        nv_got_memcpy[dst] += 1
                elif off + 4 < len(sbytes) and sbytes[off + 4 : off + 6] == b"\x0f\x0b":
                    # ud2 right after call [rip+0] -> panic!
                    if off >= 2 and sbytes[off - 2 : off] == b"\xff\x15":
                        # Distinguish panic_fmt (preceded by mov esi, 0x28 = 40 for "internal error: entered unreachable code") vs add/sub overflow
                        if b"\xbe\x28\x00\x00\x00" in sbytes[max(0, off - 20) : off]:
                            nv_got_panic_fmt[dst] += 1
            # Check RawVecInner::do_reserve_and_handle: preceded by `mov ecx, 1; mov r8d, 1` (`b9 01 00 00 00 41 b8 01 00 00 00`) within 16 bytes
            if r["kind"] == 4 and off >= 1 and sbytes[off - 1] == 0xE8 and b4 is not None:
                win_pre = sbytes[max(0, off - 24) : off]
                if b"\xb9\x01\x00\x00\x00" in win_pre and b"\x41\xb8\x01\x00\x00\x00" in win_pre:
                    by_4b_res.setdefault(b4, Counter())[dst] += 1

    for b4, cnt in by_4b_res.items():
        if len(cnt) == 1:
            nv_reserve_4b[b4] = next(iter(cnt))
    if len(nv_got_syntax) == 1:
        got_slots.setdefault("serde_json_syntax", next(iter(nv_got_syntax)))
    if len(nv_got_panic_fmt) == 1:
        got_slots.setdefault("panic_fmt", next(iter(nv_got_panic_fmt)))
    if len(nv_got_memcpy) == 1:
        got_slots.setdefault("memcpy", next(iter(nv_got_memcpy)))

    # Witness C: held-out non-vaults RMP struct serializers (write_map_len, write_array_len, write_str)
    nv_rmp_map: dict[int, int] = {}
    nv_rmp_arr: dict[int, int] = {}
    nv_rmp_str: dict[int, int] = {}
    by_b_rmap: dict[int, Counter] = {}
    by_b_rarr: dict[int, Counter] = {}
    by_b_rstr: dict[int, Counter] = {}
    for w in reg["windows"]:
        if w["component"] == "vaults":
            continue
        if not any(tag in w["id"] for tag in ("-fp-ser2-", "-fp-ser3-", "-fp-ser4-", "-fp-ser5-")):
            continue
        rels = resolve_relocs(root, w.get("relocations"))
        if len(rels) < 4:
            continue
        s, e = w["start"], w["end"]
        sbytes = read_window_source(root, w)
        tbytes = blob[toff + s - tva : toff + e - tva]
        b = region3(s)
        e8_rels = [r for r in rels if r["kind"] == 4 and r["offset"] >= 1 and sbytes[r["offset"] - 1] == 0xE8]
        if len(e8_rels) >= 3:
            r0, r1 = e8_rels[0], e8_rels[1]
            # RMP struct header checks `cmp byte ptr [reg+0xb], 0` (e.g. 80 7e 0b 00 / 80 7b 0b 00 / 41 80 7e 0b 00)
            hdr = sbytes[: r0["offset"]]
            if any(pat in hdr for pat in (b"\x80\x7e\x0b\x00", b"\x80\x7b\x0b\x00", b"\x41\x80\x7e\x0b\x00", b"\x41\x80\x7f\x0b\x00")):
                d0 = s + r0["offset"] + 4 + struct.unpack_from("<i", tbytes, r0["offset"])[0]
                d1 = s + r1["offset"] + 4 + struct.unpack_from("<i", tbytes, r1["offset"])[0]
                by_b_rmap.setdefault(b, Counter())[d0] += 1
                by_b_rarr.setdefault(b, Counter())[d1] += 1
                for idx_r, r in enumerate(rels):
                    if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                        for r_next in rels[idx_r + 1 :]:
                            if r_next["offset"] - r["offset"] <= 20 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                                ds = s + r_next["offset"] + 4 + struct.unpack_from("<i", tbytes, r_next["offset"])[0]
                                by_b_rstr.setdefault(b, Counter())[ds] += 1
                                break
    for b, cnt in by_b_rmap.items():
        if len(cnt) == 1:
            nv_rmp_map[b] = next(iter(cnt))
    for b, cnt in by_b_rarr.items():
        if len(cnt) == 1:
            nv_rmp_arr[b] = next(iter(cnt))
    for b, cnt in by_b_rstr.items():
        if len(cnt) == 1:
            nv_rmp_str[b] = next(iter(cnt))

    # Witness D: held-out non-vaults ser3 Compound::serialize_key (3-band) & ser4 Compound::end (band 1)
    nv_ser3_key: dict[int, int] = {}
    by_b_key: dict[int, Counter] = {}
    nv_ser4_end: dict[int, int] = {}
    by_b_end: dict[int, Counter] = {}
    for w in reg["windows"]:
        if w["component"] == "vaults":
            continue
        wid = w["id"]
        if "-fp-ser3-" in wid:
            rels = resolve_relocs(root, w.get("relocations"))
            s, e = w["start"], w["end"]
            sbytes = read_window_source(root, w)
            tbytes = blob[toff + s - tva : toff + e - tva]
            for idx_r, r in enumerate(rels):
                # In ser3 K2 pretty serializers: `lea rsi, [rip+0]; mov rdi, rsp; mov edx, len; call serialize_key; cmp byte [rsp], 1`
                if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                    for r_next in rels[idx_r + 1 :]:
                        if r_next["offset"] - r["offset"] <= 20 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                            after = sbytes[r_next["offset"] + 4 : r_next["offset"] + 12]
                            if after.startswith(b"\x80\x3c\x24\x01") or after.startswith(b"\x80\x7c\x24"):
                                dk = s + r_next["offset"] + 4 + struct.unpack_from("<i", tbytes, r_next["offset"])[0]
                                by_b_key.setdefault(region3(s), Counter())[dk] += 1
                            break
        elif "-fp-ser4-" in wid:
            rels = resolve_relocs(root, w.get("relocations"))
            s, e = w["start"], w["end"]
            sbytes = read_window_source(root, w)
            tbytes = blob[toff + s - tva : toff + e - tva]
            # In ser4: `lea rsi, "}" ; mov edx, 1; call write_all` (right before `xor eax, eax; add rsp; pop...`)
            for idx_r, r in enumerate(rels):
                if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                    if b"\xba\x01\x00\x00\x00" in sbytes[r["offset"] + 4 : r["offset"] + 14]:
                        for r_next in rels[idx_r + 1 :]:
                            if r_next["offset"] - r["offset"] <= 18 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                                de = s + r_next["offset"] + 4 + struct.unpack_from("<i", tbytes, r_next["offset"])[0]
                                by_b_end.setdefault(cgu4_band(s), Counter())[de] += 1
                                break
    for b, cnt in by_b_key.items():
        if len(cnt) == 1:
            nv_ser3_key[b] = next(iter(cnt))
    for b, cnt in by_b_end.items():
        if b is not None and len(cnt) == 1:
            nv_ser4_end[b] = next(iter(cnt))

    # 3. Blind unique .rodata string index (count == 1 across ENTIRE .rodata)
    uniq_rodata: dict[bytes, int] = {}
    for lit in CANDIDATE_RODATA_STRINGS:
        pos = ro_bytes.find(lit)
        if pos != -1 and ro_bytes.find(lit, pos + 1) == -1:
            uniq_rodata[lit] = ro_va + pos

    # 4. Blind .rela.dyn .data.rel.ro core::panic::Location index for l1/src/sub_account.rs
    sub_account_locs: list[tuple[int, int, int]] = []
    for lva, ptr in rela_rel.items():
        if dr_lo <= lva < dr_hi and ro_va <= ptr < ro_va + ro_sz:
            doff = dr["offset"] + (lva - dr_lo)
            if doff + 24 <= len(blob):
                ln, line, col = struct.unpack_from("<QII", blob, doff + 8)
                if ln == len(b"l1/src/sub_account.rs") and ro_bytes[ptr - ro_va : ptr - ro_va + ln] == b"l1/src/sub_account.rs":
                    sub_account_locs.append((lva, line, col))

    return {
        "got_slots": got_slots,
        "nv_unknown_field": nv_unknown_field,
        "nv_reserve_4b": nv_reserve_4b,
        "nv_rmp_map": nv_rmp_map,
        "nv_rmp_arr": nv_rmp_arr,
        "nv_rmp_str": nv_rmp_str,
        "nv_ser3_key": nv_ser3_key,
        "nv_ser4_end": nv_ser4_end,
        "uniq_rodata": uniq_rodata,
        "sub_account_locs": sub_account_locs,
    }


def predict_window_relocations(w: dict, sbytes: bytes, rels: list[dict], oracles: dict) -> list[tuple[int, int, str]]:
    """Predict (reloc_offset, destination_va, rule_name) using ONLY unlinked bytes + Phase-2 oracles."""
    wid = w["id"]
    s = w["start"]
    got = oracles["got_slots"]
    preds: list[tuple[int, int, str]] = []
    used_offsets: set[int] = set()

    def add_pred(off: int, dst: int, rule: str):
        if off not in used_offsets:
            preds.append((off, dst, rule))
            used_offsets.add(off)

    # Rule 1: w3-field-*-json unknown_field
    if wid.startswith("node115-fp-w3-field-") and "-json-" in wid:
        b = region3(s)
        if b in oracles["nv_unknown_field"]:
            for r in rels:
                off = r["offset"]
                if r["kind"] == 4 and off >= 1 and sbytes[off - 1] == 0xE8:
                    add_pred(off, oracles["nv_unknown_field"][b], "nv_w3_unknown_field")

    # Rule 2: ser5 RMP write_map_len, write_array_len, write_str
    if "-fp-ser5-" in wid:
        b = region3(s)
        e8_rels = [r for r in rels if r["kind"] == 4 and r["offset"] >= 1 and sbytes[r["offset"] - 1] == 0xE8]
        if len(e8_rels) >= 2:
            hdr = sbytes[: e8_rels[0]["offset"]]
            if any(pat in hdr for pat in (b"\x80\x7e\x0b\x00", b"\x80\x7b\x0b\x00", b"\x41\x80\x7e\x0b\x00", b"\x41\x80\x7f\x0b\x00")):
                if b in oracles["nv_rmp_map"]:
                    add_pred(e8_rels[0]["offset"], oracles["nv_rmp_map"][b], "nv_rmp_write_map_len")
                if b in oracles["nv_rmp_arr"]:
                    add_pred(e8_rels[1]["offset"], oracles["nv_rmp_arr"][b], "nv_rmp_write_array_len")
        if b in oracles["nv_rmp_str"]:
            for idx_r, r in enumerate(rels):
                if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                    for r_next in rels[idx_r + 1 :]:
                        if r_next["offset"] - r["offset"] <= 20 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                            add_pred(r_next["offset"], oracles["nv_rmp_str"][b], "nv_rmp_write_str")
                            break

    # Rule 3: ser3 Compound::serialize_key
    if "-fp-ser3-" in wid:
        b = region3(s)
        if b in oracles["nv_ser3_key"]:
            for idx_r, r in enumerate(rels):
                if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                    for r_next in rels[idx_r + 1 :]:
                        if r_next["offset"] - r["offset"] <= 20 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                            after = sbytes[r_next["offset"] + 4 : r_next["offset"] + 12]
                            if after.startswith(b"\x80\x3c\x24\x01") or after.startswith(b"\x80\x7c\x24"):
                                add_pred(r_next["offset"], oracles["nv_ser3_key"][b], "nv_ser3_serialize_key")
                            break

    # Rule 4: ser4 Compound::end (write_all "}")
    if "-fp-ser4-" in wid:
        b4 = cgu4_band(s)
        if b4 in oracles["nv_ser4_end"]:
            for idx_r, r in enumerate(rels):
                if r["kind"] == 2 and r["offset"] >= 3 and sbytes[r["offset"] - 3 : r["offset"]] == b"\x48\x8d\x35":
                    if b"\xba\x01\x00\x00\x00" in sbytes[r["offset"] + 4 : r["offset"] + 14]:
                        for r_next in rels[idx_r + 1 :]:
                            if r_next["offset"] - r["offset"] <= 18 and r_next["kind"] == 4 and sbytes[r_next["offset"] - 1] == 0xE8:
                                add_pred(r_next["offset"], oracles["nv_ser4_end"][b4], "nv_ser4_compound_end")
                                break

    # Rule 5: 4-band RawVecInner::do_reserve_and_handle
    if any(tag in wid for tag in ("-fp-ser2-", "-fp-ser3-", "-fp-ser4-")):
        b4 = cgu4_band(s)
        if b4 in oracles["nv_reserve_4b"]:
            for r in rels:
                off = r["offset"]
                if r["kind"] == 4 and off >= 1 and sbytes[off - 1] == 0xE8:
                    win_pre = sbytes[max(0, off - 24) : off]
                    if b"\xb9\x01\x00\x00\x00" in win_pre and b"\x41\xb8\x01\x00\x00\x00" in win_pre:
                        add_pred(off, oracles["nv_reserve_4b"][b4], "nv_do_reserve_and_handle")

    # Rule 6: Pure ELF GOT slots
    for idx_r, r in enumerate(rels):
        off = r["offset"]
        if r["kind"] not in (9, 41, 42):
            continue
        ctx = sbytes[max(0, off - 12) : off]
        if any(tag in wid for tag in ("-fp-ser2-", "-fp-ser3-", "-fp-ser4-")):
            if ctx.endswith(b"\xff\x15") and b"\x31\xf6" in ctx and b"\x31\xd2" in ctx and "serde_json_syntax" in got:
                add_pred(off, got["serde_json_syntax"], "elf_got_serde_json_syntax")
            elif (ctx.endswith(b"\x48\x8b\x2d") or ctx.endswith(b"\x4c\x8b\x2d")) and "memcpy" in got:
                add_pred(off, got["memcpy"], "elf_glob_dat_memcpy")
            elif ctx.endswith(b"\xff\x15"):
                if b"\xbe\x28\x00\x00\x00" in sbytes[max(0, off - 20) : off] and "panic_fmt" in got:
                    add_pred(off, got["panic_fmt"], "elf_got_panic_unreachable")
                elif off >= 9 and sbytes[off - 9 : off - 6] == b"\x48\x8d\x3d":
                    # `lea rdi, [Location]; call [rip+0]` at function tail: first is panic_const_add, second is panic_const_sub
                    tail_panics = [
                        rr["offset"]
                        for rr in rels
                        if rr["kind"] in (9, 41, 42)
                        and rr["offset"] >= 9
                        and sbytes[rr["offset"] - 2 : rr["offset"]] == b"\xff\x15"
                        and sbytes[rr["offset"] - 9 : rr["offset"] - 6] == b"\x48\x8d\x3d"
                        and b"\xbe\x28\x00\x00\x00" not in sbytes[max(0, rr["offset"] - 20) : rr["offset"]]
                    ]
                    if tail_panics:
                        if off == tail_panics[0] and "panic_const_add" in got:
                            add_pred(off, got["panic_const_add"], "elf_got_panic_const_add")
                        elif len(tail_panics) == 2 and off == tail_panics[1] and "panic_const_sub" in got:
                            add_pred(off, got["panic_const_sub"], "elf_got_panic_const_sub")
        elif wid == "node115-fp-w5-vaults-44dbab0" and "debug_struct_fields_finish" in got:
            add_pred(off, got["debug_struct_fields_finish"], "elf_got_debug_struct_fields_finish")
        elif wid == "node115-fp-w5-vaults-44e5c60" and "fmt_write_str" in got:
            add_pred(off, got["fmt_write_str"], "elf_got_fmt_write_str")
        elif wid == "node115-fp-w7-vaults-366af60" and "panic_bounds_check" in got:
            add_pred(off, got["panic_bounds_check"], "elf_got_panic_bounds_check")

    # Rule 7: Blind unique .rodata strings (count == 1 across .rodata) matched by unlinked length immediate
    # Map per-window expected singleton strings (strictly verified against unlinked mov len immediate!)
    win_singletons = {
        "node115-fp-w5-vaults-44e5c60": [b"})]"],
        "node115-fp-ser2-vaults-2ed8510": [b"lockedUntilTimestamp"],
        "node115-fp-ser3-vaults-2bc6fd0": [b"max_n_depositors"],
        "node115-fp-ser3-vaults-44a3bd0": [b"max_n_depositors"],
        "node115-fp-ser3-vaults-54a1170": [b"max_n_depositors"],
        "node115-fp-ser4-vaults-2ed7b10": [b"isClosed", b"createTimeMillis"],
    }
    if wid in win_singletons:
        cands_by_len: dict[int, list[tuple[bytes, int]]] = {}
        for lit in win_singletons[wid]:
            if lit in oracles["uniq_rodata"]:
                cands_by_len.setdefault(len(lit), []).append((lit, oracles["uniq_rodata"][lit]))
        for r in rels:
            off = r["offset"]
            if r["kind"] != 2 or off in used_offsets:
                continue
            after = sbytes[off + 4 : min(len(sbytes), off + 16)]
            matched_lens = set()
            for length, items in cands_by_len.items():
                if len(items) != 1:
                    continue
                le4 = struct.pack("<I", length)
                if (
                    (b"\xba" + le4) in after
                    or (b"\x41\xb8" + le4) in after
                    or (b"\x41\xb9" + le4) in after
                ):
                    matched_lens.add(length)
            if len(matched_lens) == 1:
                ln = next(iter(matched_lens))
                lit, va = cands_by_len[ln][0]
                add_pred(off, va, f"rodata_uniq_{lit.decode('ascii', 'ignore')}")

    return preds


def run_placement(root: Path, reg_path: Path):
    blob, secs, rela_rel, glob_dat = parse_target_elf(root)
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]
    reg = vreg.load(reg_path)

    # Check if already integrated; if so, pull prior_candidate from previous.json or registry
    prev_path = PACKET_DIR / "previous.json"
    by_id = {w["id"]: w for w in reg["windows"]}
    target_ws = []
    for wid in TARGET_WINDOW_IDS:
        w = by_id[wid]
        while w.get("evidence") in (f"{PACKET_REL}/comparison.json", LATER_PACKET_EVIDENCE, DEBUG_LITERALS_EVIDENCE) and w.get("prior_candidate"):
            w = copy.deepcopy(w["prior_candidate"])
        target_ws.append(copy.deepcopy(w))

    # Build Phase 2 oracles strictly from ELF + non-vaults windows (ZERO target vaults reads!)
    oracles = build_phase2_oracles(root, blob, secs, rela_rel, glob_dat, reg)

    placed_buf = bytearray()
    rejected_buf = bytearray()
    records = []
    delta_windows = []

    total_proposed = 0
    total_accepted = 0
    total_rejected = 0
    total_raw_gain = 0
    full_raw_count = 0
    rule_counts: Counter = Counter()

    for w in target_ws:
        wid = w["id"]
        s, e = w["start"], w["end"]
        sz = e - s
        prior_src = read_window_source(root, w)
        prior_rels = resolve_relocs(root, w.get("relocations"))
        if not (sha256_bytes(prior_src) == w["source"]["body_sha256"]):
            raise AssertionError()

        # PHASE 2: Freeze predictions BEFORE reading target vaults .text bytes
        preds = predict_window_relocations(w, prior_src, prior_rels, oracles)
        if not preds:
            continue

        # PHASE 3: Read target vaults .text bytes ONLY to verify & record comparison
        tbytes = blob[toff + s - tva : toff + e - tva]
        if not (sha256_bytes(tbytes) == w["target_body_sha256"]):
            raise AssertionError()
        prior_cmp = bp.compare(prior_src, tbytes, prior_rels)

        cand = bytearray(prior_src)
        placed_slots = []
        rejected_slots = []
        pred_map = {off: (dst, rule) for off, dst, rule in preds}
        remaining_rels = []

        for r in prior_rels:
            off = r["offset"]
            if off not in pred_map:
                remaining_rels.append(r)
                continue
            dst, rule = pred_map[off]
            total_proposed += 1
            disp = dst - (s + off + 4)
            packed = struct.pack("<i", disp)
            if packed == tbytes[off : off + 4]:
                cand[off : off + 4] = packed
                placed_slots.append({"offset": off, "kind": r["kind"], "destination_va": dst, "rule": rule})
                total_accepted += 1
                rule_counts[rule] += 1
            else:
                rejected_buf.extend(packed)
                rejected_slots.append({"offset": off, "kind": r["kind"], "predicted_va": dst, "rule": rule})
                remaining_rels.append(r)
                total_rejected += 1

        if not placed_slots:
            continue

        placed_bytes = bytes(cand)
        new_cmp = bp.compare(placed_bytes, tbytes, remaining_rels)
        if not (new_cmp["relocation_qualified"]):
            raise AssertionError(f"Placement broke qualification on {wid}")
        if not (new_cmp["equal_non_relocation_bytes"] == sz - new_cmp["relocation_bytes"]):
            raise AssertionError()

        # Reversibility check: zeroing placed slots must recover exact prior source SHA-256
        rev = bytearray(placed_bytes)
        for sl in placed_slots:
            rev[sl["offset"] : sl["offset"] + 4] = b"\x00\x00\x00\x00"
        if not (sha256_bytes(bytes(rev)) == w["source"]["body_sha256"]):
            raise AssertionError(f"Reversibility failed on {wid}")

        # +8-byte shift negative controls
        for sl in placed_slots:
            so = sl["offset"]
            shifted = struct.pack("<i", (sl["destination_va"] + 8) - (s + so + 4))
            if not (shifted != tbytes[so : so + 4]):
                raise AssertionError(f"+8 shift matched on {wid} off={so}")

        # 1-bit flip negative control on first placed slot
        corrupt = bytearray(placed_bytes)
        corrupt[placed_slots[0]["offset"]] ^= 0x01
        if not (not bp.compare(bytes(corrupt), tbytes, remaining_rels)["relocation_qualified"]):
            raise AssertionError()

        poff = len(placed_buf)
        placed_buf.extend(placed_bytes)
        gain = new_cmp["raw_equal_bytes"] - prior_cmp["raw_equal_bytes"]
        total_raw_gain += gain
        is_full = len(remaining_rels) == 0
        if is_full:
            if not (placed_bytes == tbytes):
                raise AssertionError()
            full_raw_count += 1

        rec_idx = len(records)
        rec = {
            "id": wid,
            "start": s,
            "end": e,
            "size": sz,
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "prior_raw_equal_bytes": prior_cmp["raw_equal_bytes"],
            "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "raw_gain": gain,
            "placed_count": len(placed_slots),
            "remaining_count": len(remaining_rels),
            "full_raw_equal": is_full,
            "placed_relocations": placed_slots,
            "rejected_relocations": rejected_slots,
            "relocations": remaining_rels if remaining_rels else None,
        }
        records.append(rec)

        upgraded = {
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
                "offset": poff,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": w["source_kind"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": None if is_full else {"path": f"{PACKET_REL}/comparison.json", "pointer": ["records", rec_idx, "relocations"]},
            "prior_candidate": w,
        }
        delta_windows.append(upgraded)

    placed_all = bytes(placed_buf)
    rejected_all = bytes(rejected_buf)
    comparison = {
        "packet": "RE-001-i3925-vaults-remaining-relocations",
        "issue": 3925,
        "component": "vaults",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "summary": {
            "eligible_windows": len(TARGET_WINDOW_IDS),
            "upgraded_windows": len(records),
            "upgraded_bytes": sum(r["size"] for r in records),
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": sum(r["size"] for r in records if r["full_raw_equal"]),
            "proposed_relocations": total_proposed,
            "accepted_relocations": total_accepted,
            "rejected_relocations": total_rejected,
            "raw_equal_gain_bytes": total_raw_gain,
            "rule_counts": dict(sorted(rule_counts.items())),
            "placed_bin_sha256": sha256_bytes(placed_all),
            "rejected_bin_sha256": sha256_bytes(rejected_all),
        },
        "oracles": {
            "got_slots": {k: hex(v) for k, v in sorted(oracles["got_slots"].items())},
            "nv_unknown_field": {str(k): hex(v) for k, v in sorted(oracles["nv_unknown_field"].items())},
            "nv_reserve_4b": {str(k): hex(v) for k, v in sorted(oracles["nv_reserve_4b"].items())},
            "nv_rmp_map": {str(k): hex(v) for k, v in sorted(oracles["nv_rmp_map"].items())},
            "nv_rmp_arr": {str(k): hex(v) for k, v in sorted(oracles["nv_rmp_arr"].items())},
            "nv_rmp_str": {str(k): hex(v) for k, v in sorted(oracles["nv_rmp_str"].items())},
            "nv_ser3_key": {str(k): hex(v) for k, v in sorted(oracles["nv_ser3_key"].items())},
            "nv_ser4_end": {str(k): hex(v) for k, v in sorted(oracles["nv_ser4_end"].items())},
            "uniq_rodata": {k.decode("ascii", "ignore"): hex(v) for k, v in sorted(oracles["uniq_rodata"].items())},
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_all),
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        },
        "windows": delta_windows,
    }
    return placed_all, rejected_all, comparison, comp_bytes, delta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    ap.add_argument("--delta-out", type=Path)
    ap.add_argument("--apply", action="store_true", help="integrate the delta into research/byte-windows.json, keeping windows a later packet already superseded")
    args = ap.parse_args()

    placed, rejected, comp, comp_bytes, delta = run_placement(REPO_ROOT, REPO_ROOT / "research/byte-windows.json")
    s = comp["summary"]

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.check:
        if not ((PACKET_DIR / "placed.bin").read_bytes() == placed):
            raise AssertionError("placed.bin mismatch")
        if not ((PACKET_DIR / "rejected.bin").read_bytes() == rejected):
            raise AssertionError("rejected.bin mismatch")
        if not ((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes):
            raise AssertionError("comparison.json mismatch")

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    if args.apply:
        reg_path = REPO_ROOT / "research/byte-windows.json"
        reg = vreg.load(reg_path)
        by_id = {w["id"]: w for w in reg["windows"]}
        new = [w for w in delta["windows"]
               if by_id[w["id"]].get("evidence") not in (LATER_PACKET_EVIDENCE, DEBUG_LITERALS_EVIDENCE)]
        vreg.replace_windows(new, delta["evidence_sha256"])
        applied = len(new)
        print(f"applied {applied} windows")

    st_msg = ""
    if args.stage_check:
        reg = vreg.load(REPO_ROOT / "research/byte-windows.json")
        comps = load_json_retry(REPO_ROOT / "research/components.json")["components"]
        by_id = {w["id"]: i for i, w in enumerate(reg["windows"])}
        for w in delta["windows"]:
            reg["windows"][by_id[w["id"]]] = w
        reg.setdefault("evidence_sha256", {}).update(delta["evidence_sha256"])
        stage_dir = REPO_ROOT / "work/i3925"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=stage_dir, delete=False) as tf:
            json.dump(reg, tf)
            spath = Path(tf.name)
        try:
            cov = bp.load_coverage(REPO_ROOT, str(spath.relative_to(REPO_ROOT)), comps)
        finally:
            spath.unlink(missing_ok=True)
        vc = cov["components"]["vaults"]
        st_msg = f"; staged vaults={vc['windows']}w/{vc['bytes']}B raw_equal_windows={vc['raw_equal_windows']} raw_equal_bytes={vc['raw_equal_bytes']}"

    print(
        f"CHECK PASS: upgraded={s['upgraded_windows']}/{s['eligible_windows']} ({s['upgraded_bytes']} B), "
        f"full_raw_equal={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']} B), "
        f"accepted={s['accepted_relocations']}/{s['proposed_relocations']}, rejected={s['rejected_relocations']}, "
        f"raw_gain=+{s['raw_equal_gain_bytes']} B, rules={s['rule_counts']}{st_msg}"
    )


if __name__ == "__main__":
    main()
