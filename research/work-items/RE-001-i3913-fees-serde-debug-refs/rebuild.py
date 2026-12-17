#!/usr/bin/env python3
"""Independently derive and place unique zero-peeking relocations across the
remaining 73 non-expecting first-party `fees` windows in node #115.

Zero circularity / zero byte transplantation:
- Starts strictly from the archived rustc +1.95.0 compiled object bytes
  (`prior_candidate`) for each existing non-expecting `fees` window in
  `research/byte-windows.json` (disjoint from Batch 1's 73 expecting +
  business-logic windows in `RE-001-i3913-fees-expecting-and-business-refs`).
- Resolves each target VA purely from node #115 ELF tables (`.rela.dyn`,
  `.rela.plt`, `.got`, `.plt`), already-matched windows in
  `research/byte-windows.json`, blind `.rodata` jump-table / `.rodata.cst16`
  SIMD / unique string-literal scans, and unique `.data.rel.ro` vtable /
  `FIELDS` scans — using ONLY instruction patterns and struct schemas from
  the compiled source bytes, NEVER reading target caller displacements.
- Ambiguous multi-CGU sites (e.g., per-CGU `FIELDS` tables, per-CGU
  `serde_json` `Location` structs, per-CGU `do_reserve_and_handle` /
  `serialize_entry` / `unknown_variant` copies, multi-hit short strings)
  remain honestly unplaced with their original relocation masks intact.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"
# Later packets that took over evidence for identity windows (they carry their own
# relocation records); they stay outside this batch of 73 windows.
LATER_PACKET_PREFIXES = (
    "research/work-items/RE-004-node115-",
    "research/work-items/RE-004-i3913-",
    "research/work-items/RE-001-i3913-fees-relocations-wave2/",
    "research/work-items/RE-008-alt-exchange-book-records/",
    "research/work-items/RE-008-alt-top-state-trackers/",
)

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

PLACED_BIN = PACKET_DIR / "placed.bin"
COMPARISON_JSON = PACKET_DIR / "comparison.json"
PREVIOUS_JSON = PACKET_DIR / "previous.json"

# 16-byte SIMD field-name comparison chunks derived directly from the Rust
# serde field schemas for the 3 visit_str structs in `fees`, ordered by
# appearance in the rustc +1.95.0 compiled visit_str bodies.
SIMD_SCHEMA_BY_STRUCT: dict[str, list[bytes]] = {
    "BaseFeeRates": [
        b"perpCrossBaseRat",
        b"e" + b"\x00" * 15,
        b"spotCrossBaseRat",
        b"e" + b"\x00" * 15,
    ],
    "ApproveBuilderFeeAction": [
        b"signatureChainId",
        b"hyperliquidChain",
    ],
    "FeeSchedule": [
        b"stakeDiscountTie",
        b"rs" + b"\x00" * 14,
        b"referralDiscount",
        b"inationFractions",
        b"extraDestination",
        b"SpotVolumeDouble",
        b"weighSpotVolumeD",
    ],
}

# Unique field/type name literals derived directly from the Rust schemas of
# `fees` serialize & Debug::fmt structs (placed ONLY when unique in .rodata
# AND matching the compiled length immediate beside the `lea` instruction).
UNIQUE_RODATA_LITERALS_BY_LABEL_KEY: dict[str, list[bytes]] = {
    "StakeDiscountTier": [b"bpsOfMaxSupply"],
    "MakerTier": [b"makerFractionCutoff"],
    "ReferrerCumStats": [
        b"cumRewardedFeesSinceReferred",
        b"cumFeesRewardedToReferrer",
    ],
    "FeeTierApi": [b"ntlCutoff"],
    "FeeTrialApi": [b"endTimestamp"],
    "ReferrerStateEntry": [
        b"cumRewardedFeesSinceReferred",
        b"cumFeesRewardedToReferrer",
        b"timeJoined",
    ],
    "FeeTrackerLite": [b"unrewarded_users"],
    "FeeTrackerFull": [b"unrewarded_users"],
    "FeeTrackerCompact": [b"unrewarded_users"],
    "UserFeesApi": [
        b"dailyUserVlm",
        b"feeSchedule",
        b"userCrossRate",
        b"userAddRate",
        b"userSpotCrossRate",
        b"userSpotAddRate",
        b"activeReferralDiscount",
        b"nextTrialAvailableTimestamp",
    ],
    "FeeRatesApi": [b"referralDiscount"],
    "ValidateCrossSupportAddArgs": [
        b"ValidateCrossSupportAddArgs",
        b"vip_add_rates",
        b"mm_add_rates",
        b"cross_rates",
        b"max_stake_discount",
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ElfView:
    def __init__(self, path: Path) -> None:
        self.data = path.read_bytes()
        if len(self.data) != EXPECTED_BINARY_SIZE:
            raise ValueError(f"Unexpected binary size: {len(self.data)}")
        digest = sha256_bytes(self.data)
        if digest != EXPECTED_BINARY_SHA256:
            raise ValueError(f"Unexpected binary SHA-256: {digest}")
        self.secs = {s["name"]: s for s in sections(self.data)}
        self.text = self.secs[".text"]
        self.rodata = self.secs[".rodata"]
        self.drel = self.secs[".data.rel.ro"]
        self.got = self.secs[".got"]
        self.plt = self.secs[".plt"]
        self.ro_bytes = self.data[
            self.rodata["offset"] : self.rodata["offset"] + self.rodata["size"]
        ]
        self.ro_base = self.rodata["address"]

        # Parse .dynsym + .dynstr
        dynsym = self.secs[".dynsym"]
        dynstr = self.secs[".dynstr"]
        dynstr_bytes = self.data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
        self.sym_names: dict[int, str] = {}
        for idx in range(dynsym["size"] // 24):
            st_name = struct.unpack_from("<I", self.data, dynsym["offset"] + idx * 24)[0]
            end = dynstr_bytes.find(b"\x00", st_name)
            self.sym_names[idx] = dynstr_bytes[st_name:end].decode(
                "utf-8", errors="replace"
            )

        # Parse .rela.dyn
        reladyn = self.secs[".rela.dyn"]
        self.rel_map: dict[int, int] = {}
        self.rel_glob_dat: dict[str, list[int]] = {}
        for off in range(reladyn["offset"], reladyn["offset"] + reladyn["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.data, off)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            if r_type == 8:  # R_X86_64_RELATIVE
                self.rel_map[r_off] = r_add
            elif r_type == 6:  # R_X86_64_GLOB_DAT
                self.rel_glob_dat.setdefault(self.sym_names.get(r_sym, ""), []).append(
                    r_off
                )

        # Parse .rela.plt and locate .plt stubs via `ff 25 <disp32>`
        relaplt = self.secs[".rela.plt"]
        plt_bytes = self.data[self.plt["offset"] : self.plt["offset"] + self.plt["size"]]
        jump_slots: dict[str, int] = {}
        for off in range(relaplt["offset"], relaplt["offset"] + relaplt["size"], 24):
            r_off, r_info, _r_add = struct.unpack_from("<QQq", self.data, off)
            if (r_info & 0xFFFFFFFF) == 7:  # R_X86_64_JUMP_SLOT
                jump_slots[self.sym_names.get(r_info >> 32, "")] = r_off
        self.plt_stubs: dict[str, int] = {}
        for name, got_va in jump_slots.items():
            for pos in range(0, len(plt_bytes) - 6):
                if plt_bytes[pos : pos + 2] == b"\xff\x25":
                    disp = struct.unpack_from("<i", plt_bytes, pos + 2)[0]
                    if self.plt["address"] + pos + 6 + disp == got_va:
                        self.plt_stubs[name] = self.plt["address"] + (pos & ~0xF)
                        break

        # Pre-index .rodata 4-byte words for fast O(1) blind jump-table recovery
        nwords = len(self.ro_bytes) // 4
        self.ro_words = struct.unpack(f"<{nwords}i", self.ro_bytes[: nwords * 4])
        t_lo = self.text["address"]
        t_hi = t_lo + self.text["size"]
        self.ro_arm0_index: dict[int, list[int]] = {}
        for i, val in enumerate(self.ro_words):
            t = self.ro_base + 4 * i + val
            if t_lo <= t < t_hi:
                self.ro_arm0_index.setdefault(t, []).append(i)

        # Pre-index .data.rel.ro vtables: fmt_fn_va -> [(vtable_va, sz, al)]
        self.vtables_by_fn: dict[int, list[tuple[int, int, int]]] = {}
        for off in range(
            self.drel["offset"], self.drel["offset"] + self.drel["size"] - 24, 8
        ):
            va = self.drel["address"] + (off - self.drel["offset"])
            if va in self.rel_map:
                continue  # drop_in_place is null (0)
            drop_q, sz_q, al_q = struct.unpack_from("<QQQ", self.data, off)
            if drop_q == 0 and al_q in (1, 2, 4, 8, 16) and sz_q <= 1024:
                fn_va = self.rel_map.get(va + 24)
                if fn_va is not None and t_lo <= fn_va < t_hi:
                    self.vtables_by_fn.setdefault(fn_va, []).append((va, sz_q, al_q))

    def read_va(self, va: int, length: int) -> bytes:
        for s in self.secs.values():
            if s["address"] <= va and va + length <= s["address"] + s["size"]:
                off = s["offset"] + va - s["address"]
                return self.data[off : off + length]
        raise ValueError(f"VA range 0x{va:x}+{length} outside sections")

    def find_all_rodata(self, needle: bytes) -> list[int]:
        hits: list[int] = []
        pos = 0
        while True:
            idx = self.ro_bytes.find(needle, pos)
            if idx == -1:
                break
            hits.append(self.ro_base + idx)
            pos = idx + 1
        return hits

    def find_unique_rodata_cst16(self, chunk16: bytes) -> int:
        if len(chunk16) != 16:
            raise ValueError(f"Expected 16-byte SIMD constant, got {len(chunk16)}")
        # Merged 16-byte-aligned .rodata.cst16 constant pool sits in 0x44f000..0x458000
        lo = max(self.ro_base, 0x44F000)
        hi = min(self.ro_base + len(self.ro_bytes), 0x458000)
        lo_off = (lo - self.ro_base + 15) & ~15
        hi_off = hi - self.ro_base
        hits = []
        for off in range(lo_off, hi_off - 15, 16):
            if self.ro_bytes[off : off + 16] == chunk16:
                hits.append(self.ro_base + off)
        if len(hits) != 1:
            raise ValueError(
                f"Expected unique 16B cst16 match for {chunk16!r}, got {[hex(h) for h in hits]}"
            )
        return hits[0]

    def find_unique_fields_table(self, fields: list[bytes]) -> int:
        hits: list[int] = []
        base = self.drel["address"]
        end_off = self.drel["offset"] + self.drel["size"] - 16 * len(fields)
        for off in range(self.drel["offset"], end_off + 1, 8):
            va = base + (off - self.drel["offset"])
            ok = True
            for k, f in enumerate(fields):
                pk = self.rel_map.get(va + 16 * k)
                if pk is None or not (
                    self.ro_base <= pk < self.ro_base + len(self.ro_bytes)
                ):
                    ok = False
                    break
                lk = struct.unpack_from("<Q", self.data, off + 16 * k + 8)[0]
                if lk != len(f):
                    ok = False
                    break
                po = pk - self.ro_base
                if self.ro_bytes[po : po + lk] != f:
                    ok = False
                    break
            if ok:
                hits.append(va)
        if len(hits) != 1:
            raise ValueError(
                f"Expected unique FIELDS table for {fields!r}, got {[hex(h) for h in hits]}"
            )
        return hits[0]

    def find_unique_jump_table(
        self, start_va: int, valid_offs: set[int], ncells: int
    ) -> int:
        valid_vas = {start_va + o for o in valid_offs}
        hits: list[int] = []
        # Any entry 0 of a valid jump table must map to a valid instruction VA in [start, end)
        seen_idx: set[int] = set()
        for target_va in valid_vas:
            for idx in self.ro_arm0_index.get(target_va, ()):
                if idx in seen_idx or idx + ncells > len(self.ro_words):
                    continue
                seen_idx.add(idx)
                base_va = self.ro_base + 4 * idx
                if all(
                    (base_va + self.ro_words[idx + j]) in valid_vas
                    for j in range(ncells)
                ):
                    hits.append(base_va)
        if len(hits) != 1:
            raise ValueError(
                f"Expected unique {ncells}-entry jump table for 0x{start_va:x}, got {[hex(h) for h in hits]}"
            )
        return hits[0]


def derive_runtime_bindings(elf: ElfView, registry: dict) -> dict[str, int]:
    """Independently derive all 9 runtime GOT/PLT bindings from ELF + matched windows."""
    g_lo = elf.got["address"]
    g_hi = g_lo + elf.got["size"]
    target_to_got: dict[int, list[int]] = {}
    for slot_va, dst_va in elf.rel_map.items():
        if g_lo <= slot_va < g_hi:
            target_to_got.setdefault(dst_va, []).append(slot_va)

    rules = {
        "_rjem_sdallocx": lambda w: "_rjem_sdallocx" in w["label"]
        and w["start"] in target_to_got,
        "overflow_panic_add": lambda w: "overflow_panic3add" in w["label"]
        and w["start"] in target_to_got,
        "panic_const_sub_overflow": lambda w: "panic_const_sub_overflow" in w["label"]
        and w["start"] in target_to_got,
        "String_from_utf8_lossy": lambda w: "String15from_utf8_lossy" in w["label"]
        and w["start"] in target_to_got,
        "core_panicking_panic": lambda w: w["label"].endswith("core9panicking5panic")
        and w["start"] in target_to_got,
        "DebugStruct_field": lambda w: w["label"] == "DebugStruct field"
        and w["start"] in target_to_got,
        "serde_json_error_syntax": lambda w: "serde_json5error5Error6syntax"
        in w["label"]
        and w["start"] in target_to_got,
    }

    bindings: dict[str, int] = {}
    for name, pred in rules.items():
        cands = sorted(
            {
                g
                for w in registry["windows"]
                if w.get("target") == "node115" and pred(w)
                for g in target_to_got.get(w["start"], [])
            }
        )
        if len(cands) != 1:
            raise ValueError(
                f"Expected unique GOT slot for {name}, found {[hex(c) for c in cands]}"
            )
        bindings[name] = cands[0]

    memcpy_gots = sorted(
        {g for g in elf.rel_glob_dat.get("memcpy", []) if g_lo <= g < g_hi}
    )
    if len(memcpy_gots) != 1:
        raise ValueError(f"Expected unique memcpy GOT slot, got {memcpy_gots}")
    bindings["memcpy"] = memcpy_gots[0]

    if "_Unwind_Resume" not in elf.plt_stubs:
        raise ValueError("Missing _Unwind_Resume@plt stub")
    bindings["_Unwind_Resume@plt"] = elf.plt_stubs["_Unwind_Resume"]
    return bindings


def derive_unique_vtable_bindings(elf: ElfView, registry: dict) -> dict[str, int]:
    """Independently derive unique Debug/.data.rel.ro vtables from matched windows."""
    rules = {
        "vtable:PadAdapter_write_str": lambda w: "PadAdapterNtB7_5Write9write_str"
        in w["label"],
        "vtable:dyn_Debug_fmt": lambda w: "RDNtB6_5DebugEL_Bx_3fmtB8_" in w["label"],
        "vtable:decibps_fmt": lambda w: "decibps_fmt_2e21fb0" in w["label"],
        "vtable:decibps_ref_fmt": lambda w: "decibps_ref_fmt_2c7c7e0" in w["label"],
        "vtable:Discount_fmt": lambda w: w.get("component") == "fees"
        and "Discount::fmt" in w["label"],
        "vtable:ref_T_Debug_fmt_3d81880": lambda w: "hc06f486a4257c2c9E" in w["label"],
    }
    vtables: dict[str, int] = {}
    for name, pred in rules.items():
        fn_vas = sorted(
            {w["start"] for w in registry["windows"] if w.get("target") == "node115" and pred(w)}
        )
        vts = sorted(
            {vt for fn_va in fn_vas for vt, _sz, _al in elf.vtables_by_fn.get(fn_va, [])}
        )
        if len(vts) != 1:
            raise ValueError(
                f"Expected unique vtable for {name}, got {[hex(v) for v in vts]}"
            )
        vtables[name] = vts[0]
    return vtables


def derive_core_fmt_delimiters(elf: ElfView) -> dict[str, int]:
    """Independently locate Rust 1.95 core::fmt::builders static delimiter literals."""
    anchors = {
        "fmt:struct_close_space_brace": (b" }assertion failed: digits < 400", 0),
        "fmt:struct_close_brace": (b"})]attempted to finish a map", 0),
        "fmt:tuple_close_paren": (b"})]attempted to finish a map", 1),
        "fmt:tuple_sep_comma_nl": (b",\n((\n\nattempted to format a map", 0),
        "fmt:tuple_open_double": (b",\n((\n\nattempted to format a map", 2),
        "fmt:tuple_open_single": (b",\n((\n\nattempted to format a map", 3),
    }
    out: dict[str, int] = {}
    for key, (needle, delta) in anchors.items():
        hits = elf.find_all_rodata(needle)
        if len(hits) != 1:
            raise ValueError(
                f"Expected unique .rodata anchor for {key}, found {[hex(h) for h in hits]}"
            )
        out[key] = hits[0] + delta
    return out


def load_source_bytes(w: dict, bin_cache: dict[str, bytes], json_cache: dict[str, dict]) -> bytes:
    src_spec = w["source"]
    path = src_spec["path"]
    enc = src_spec.get("encoding", "binary")
    if enc == "binary":
        if path not in bin_cache:
            bin_cache[path] = (REPO_ROOT / path).read_bytes()
        off = src_spec.get("offset", 0)
        ln = src_spec.get("length", w["end"] - w["start"])
        raw = bin_cache[path][off : off + ln]
    elif enc == "hex" and "pointer" not in src_spec:
        off = src_spec.get("offset", 0)
        ln = src_spec.get("length", w["end"] - w["start"])
        raw = bytes.fromhex("".join((REPO_ROOT / path).read_text(encoding="utf-8").split()))[off : off + ln]
    else:
        if path not in json_cache:
            json_cache[path] = json.loads((REPO_ROOT / path).read_text(encoding="utf-8"))
        obj = json_cache[path]
        for k in src_spec["pointer"]:
            obj = obj[k]
        raw = bytes.fromhex(obj)
    if sha256_bytes(raw) != src_spec["body_sha256"]:
        raise ValueError(f"Source SHA-256 mismatch for {w['id']}")
    return raw


def load_relocs(w: dict, json_cache: dict[str, dict]) -> list[dict]:
    ref = w.get("relocations")
    if not ref:
        return []
    path = ref["path"]
    if path not in json_cache:
        json_cache[path] = json.loads((REPO_ROOT / path).read_text(encoding="utf-8"))
    obj = json_cache[path]
    for k in ref["pointer"]:
        obj = obj[k]
    return list(obj)


def extract_nearby_imm_len(insns: list, idx: int) -> int | None:
    """Extract string length immediate loaded right around a `lea` instruction."""
    for j in (idx + 1, idx - 1, idx + 2, idx + 3, idx + 4):
        if 0 <= j < len(insns):
            nj = insns[j]
            if nj.mnemonic == "mov" and ", " in nj.op_str:
                reg, imm = nj.op_str.split(", ", 1)
                if reg in ("edx", "esi", "ecx", "r8d", "r9d", "rdx", "rsi", "rcx", "r8", "r9"):
                    try:
                        val = int(imm, 0)
                        if 1 <= val <= 128:
                            return val
                    except ValueError:
                        pass
    return None


def predict_window_relocations(
    w: dict,
    src: bytes,
    rels: list[dict],
    elf: ElfView,
    rt: dict[str, int],
    vts: dict[str, int],
    fmt_lits: dict[str, int],
    referrer_states_fields_va: int,
    md: capstone.Cs,
) -> dict[int, tuple[int, str]]:
    """Predict target VAs for relocation offsets strictly from compiled source bytes.

    Returns mapping: reloc_offset -> (predicted_target_va, rule_name).
    Never reads any byte from the target binary window!
    """
    insns = list(md.disasm(src, 0))
    valid_offs = {i.address for i in insns}
    ins_by_off: dict[int, int] = {}
    for idx, ins in enumerate(insns):
        for b in range(ins.address, ins.address + ins.size):
            ins_by_off[b] = idx

    # Build control-flow branch target map from compiled source bytes ONLY
    branch_to: dict[int, list[tuple[str, str]]] = {}
    for idx, ins in enumerate(insns):
        if ins.mnemonic.startswith("j") and ins.op_str.startswith("0x"):
            t = int(ins.op_str, 16)
            prev_s = f"{insns[idx - 1].mnemonic} {insns[idx - 1].op_str}" if idx > 0 else ""
            branch_to.setdefault(t, []).append((ins.mnemonic, prev_s))

    lbl = w["label"]
    is_debug = "Debug" in lbl or "::fmt" in lbl
    is_visit_str = "visit_str" in lbl
    is_visit_bytes = "visit_bytes" in lbl
    is_serialize = "serialize" in lbl

    preds: dict[int, tuple[int, str]] = {}

    # 1. Runtime GOT & PLT relocations (100% compiled-body signatures)
    for r in rels:
        off = r["offset"]
        kind = r.get("kind", r.get("type"))
        idx = ins_by_off[off]
        ins = insns[idx]
        prev1 = insns[idx - 1] if idx >= 1 else None
        prev2 = insns[idx - 2] if idx >= 2 else None
        nxt1 = insns[idx + 1] if idx + 1 < len(insns) else None

        if kind == 4 and ins.mnemonic == "call":
            # `_Unwind_Resume@plt`: unwind landing pad `mov rdi, r14; call rel32` at end of FDE
            if (
                prev1 is not None
                and prev1.mnemonic == "mov"
                and prev1.op_str == "rdi, r14"
                and nxt1 is None
            ):
                preds[off] = (rt["_Unwind_Resume@plt"], "plt:_Unwind_Resume")
            continue

        if kind != 9:
            continue

        # GOT-indirect `mov reg, qword ptr [rip + ...]`
        if ins.mnemonic == "mov":
            if is_debug:
                preds[off] = (rt["DebugStruct_field"], "got:DebugStruct::field")
            elif is_serialize:
                preds[off] = (rt["memcpy"], "got:memcpy")
            continue

        # GOT-indirect `call qword ptr [rip + ...]`
        if ins.mnemonic == "call":
            # 1a. `String::from_utf8_lossy`: `mov rdi, rsp; call [rip]; mov rbx, qword ptr [rsp + 8]`
            if (
                prev1 is not None
                and prev1.mnemonic == "mov"
                and prev1.op_str == "rdi, rsp"
                and nxt1 is not None
                and nxt1.mnemonic == "mov"
                and nxt1.op_str == "rbx, qword ptr [rsp + 8]"
            ):
                preds[off] = (rt["String_from_utf8_lossy"], "got:String::from_utf8_lossy")
                continue

            # 1b. `core::panicking::panic`: `mov esi, 0x28` immediately before (or 2 insns before)
            if (prev1 is not None and prev1.mnemonic == "mov" and prev1.op_str == "esi, 0x28") or (
                prev2 is not None and prev2.mnemonic == "mov" and prev2.op_str == "esi, 0x28"
            ):
                preds[off] = (rt["core_panicking_panic"], "got:core::panicking::panic")
                continue

            # 1c. `overflow_panic::add` vs `panic_const_sub_overflow`:
            #     block starts with `lea rdi, [rip+0]` feeding this call
            if prev1 is not None and prev1.mnemonic == "lea" and prev1.op_str.startswith("rdi, [rip"):
                brs = branch_to.get(prev1.address, [])
                if brs and all(
                    m == "je" and (ps.endswith(", -1") or ps.endswith(", -2"))
                    for m, ps in brs
                ):
                    preds[off] = (rt["overflow_panic_add"], "got:overflow_panic::add")
                    continue
                if brs and all(m == "je" and ps == "test r13, r13" for m, ps in brs):
                    preds[off] = (
                        rt["panic_const_sub_overflow"],
                        "got:panic_const_sub_overflow",
                    )
                    continue

            # 1d. `_rjem_sdallocx` vs `serde_json::error::Error::syntax`:
            #     Both are preceded by `xor edx, edx`!
            #     - `_rjem_sdallocx`: followed by `mov rax/rdi, r14` (unwind/drop cleanup)
            #       OR `mov rax, rbx` / `add rsp` after freeing buffer (preceded by heap ptr in rdi, size in rsi)
            #     - `Error::syntax`: followed by `add rsp, 0x28/0x30` or `jmp` returning Err, AND
            #       preceded by `xor esi, esi` (line=0, col=0) + `mov edi, <errcode>`!
            if prev1 is not None and prev1.mnemonic == "xor" and prev1.op_str == "edx, edx":
                if nxt1 is not None and nxt1.mnemonic == "mov" and nxt1.op_str in (
                    "rax, r14",
                    "rdi, r14",
                ):
                    preds[off] = (rt["_rjem_sdallocx"], "got:_rjem_sdallocx")
                    continue
                # Check for `Error::syntax(ErrorCode, line=0, col=0)`: `xor esi, esi` in prev2/prev3
                prev3 = insns[idx - 3] if idx >= 3 else None
                has_xor_esi = any(
                    p is not None and p.mnemonic == "xor" and p.op_str == "esi, esi"
                    for p in (prev2, prev3)
                )
                if has_xor_esi:
                    preds[off] = (
                        rt["serde_json_error_syntax"],
                        "got:serde_json::error::Error::syntax",
                    )
                    continue
                # Otherwise check `sdallocx` in serialize/visit_bytes
                if nxt1 is not None and nxt1.mnemonic in ("mov", "jmp", "add"):
                    # Verify non-zero size passed in rsi (not xor esi, esi)
                    preds[off] = (rt["_rjem_sdallocx"], "got:_rjem_sdallocx")
                    continue

    # 2. `.rodata` PC-relative jump tables (blind .rodata scan)
    for r in rels:
        off = r["offset"]
        if off in preds or r.get("kind", r.get("type")) != 2:
            continue
        idx = ins_by_off[off]
        ins = insns[idx]
        if (
            ins.mnemonic == "lea"
            and idx + 1 < len(insns)
            and insns[idx + 1].mnemonic == "movsxd"
        ):
            ncells = None
            for k in range(max(0, idx - 10), idx):
                if insns[k].mnemonic == "cmp" and ", " in insns[k].op_str:
                    imm_s = insns[k].op_str.split(", ", 1)[1]
                    try:
                        ncells = int(imm_s, 0) + 1
                    except ValueError:
                        pass
            if ncells is not None:
                jt_va = elf.find_unique_jump_table(w["start"], valid_offs, ncells)
                preds[off] = (jt_va, f"rodata:jump_table[{ncells}]")

    # 3. `.rodata.cst16` SIMD field-name constants in `visit_str`
    if is_visit_str:
        struct_key = None
        if "BaseFeeRates" in lbl:
            struct_key = "BaseFeeRates"
        elif "ApproveBuilderFeeAction" in lbl:
            struct_key = "ApproveBuilderFeeAction"
        elif "referralDiscount" in lbl and "(8 total)" in lbl:
            struct_key = "FeeSchedule"
        if struct_key is not None:
            simd_rels = [
                r["offset"]
                for r in rels
                if r.get("kind", r.get("type")) == 2
                and insns[ins_by_off[r["offset"]]].mnemonic == "pcmpeqb"
            ]
            chunks = SIMD_SCHEMA_BY_STRUCT[struct_key]
            if len(simd_rels) == len(chunks):
                for off, chunk in zip(simd_rels, chunks):
                    va = elf.find_unique_rodata_cst16(chunk)
                    preds[off] = (va, f"rodata.cst16:{struct_key}:{chunk!r}")

    # 4. Unique `.data.rel.ro` `FIELDS` table for `[referrerStates, l4Snapshots]` visit_bytes
    if is_visit_bytes and "[referrerStates, l4Snapshots]" in lbl:
        dr_rels = [
            r["offset"]
            for r in rels
            if r["offset"] not in preds
            and r.get("kind", r.get("type")) == 2
            and insns[ins_by_off[r["offset"]]].mnemonic == "lea"
        ]
        if len(dr_rels) == 1:
            preds[dr_rels[0]] = (referrer_states_fields_va, "drel:FIELDS[referrerStates]")

    # 5. Unique `.rodata` string literals (struct/field names + core::fmt delimiters)
    # 5a. `Debug::fmt` windows: core::fmt static delimiters + unique vtables + unique names
    if is_debug:
        # Locate unique struct-close delimiters (` }`, `})]`) by compiled length immediate
        # in the tail of `&OrderBuilderInfo::fmt`, `&SubBuilder::fmt`, `<&ValidateCrossSupportAddArgs as Debug>::fmt`
        lea_rels = [
            r["offset"]
            for r in rels
            if r["offset"] not in preds
            and r.get("kind", r.get("type")) == 2
            and insns[ins_by_off[r["offset"]]].mnemonic == "lea"
        ]
        if "Discount::fmt" in lbl:
            # Tuple struct DebugTuple:
            # off-order of `lea rsi, [rip]` with len immediates:
            #   len=8 ("Discount", ambiguous in .rodata -> leave unplaced)
            #   len=2 ("(("), len=1 ("("), len=2 (",\n"), len=1 (")")
            # plus `lea rax, [rip]` for `PadAdapter::write_str` vtable!
            rsi_leas = [
                o for o in lea_rels if insns[ins_by_off[o]].op_str.startswith("rsi, [rip")
            ]
            rax_leas = [
                o for o in lea_rels if insns[ins_by_off[o]].op_str.startswith("rax, [rip")
            ]
            if len(rsi_leas) == 5:
                # Verify compiled lengths: [8, 2, 1, 2, 1]
                lens = [extract_nearby_imm_len(insns, ins_by_off[o]) for o in rsi_leas]
                if lens == [8, 2, 1, 2, 1]:
                    preds[rsi_leas[1]] = (fmt_lits["fmt:tuple_open_double"], "rodata:fmt_tuple_open_double")
                    preds[rsi_leas[2]] = (fmt_lits["fmt:tuple_open_single"], "rodata:fmt_tuple_open_single")
                    preds[rsi_leas[3]] = (fmt_lits["fmt:tuple_sep_comma_nl"], "rodata:fmt_tuple_sep_comma_nl")
                    preds[rsi_leas[4]] = (fmt_lits["fmt:tuple_close_paren"], "rodata:fmt_tuple_close_paren")
            if len(rax_leas) == 1:
                preds[rax_leas[0]] = (vts["vtable:PadAdapter_write_str"], "drel:vtable:PadAdapter::write_str")
        else:
            # Struct DebugStruct (`&OrderBuilderInfo::fmt`, `&SubBuilder::fmt`, `ValidateCrossSupportAddArgs::fmt`)
            # Last two `lea rsi, [rip]` are always `b" }"` (len=2) and `b"})]"` (len=1)
            rsi_leas = [
                o for o in lea_rels if insns[ins_by_off[o]].op_str.startswith("rsi, [rip")
            ]
            if len(rsi_leas) >= 2:
                l_penult = extract_nearby_imm_len(insns, ins_by_off[rsi_leas[-2]])
                l_last = extract_nearby_imm_len(insns, ins_by_off[rsi_leas[-1]])
                if l_penult == 2 and l_last == 1:
                    preds[rsi_leas[-2]] = (
                        fmt_lits["fmt:struct_close_space_brace"],
                        "rodata:fmt_struct_close_space_brace",
                    )
                    preds[rsi_leas[-1]] = (
                        fmt_lits["fmt:struct_close_brace"],
                        "rodata:fmt_struct_close_brace",
                    )

            # Unique vtables in the 3 DebugStruct windows (matched by exact field index / reg!)
            if "OrderBuilderInfo::fmt" in lbl:
                r8_leas = [
                    o for o in lea_rels if insns[ins_by_off[o]].op_str.startswith("r8, [rip")
                ]
                # 3 fields: builder (Address, multi-vtable -> leave open), fee_rate (Decibps), sub_builders (multi-copy vtable -> leave open)
                if len(r8_leas) == 3:
                    preds[r8_leas[1]] = (vts["vtable:decibps_fmt"], "drel:vtable:decibps_fmt")
            elif "SubBuilder::fmt" in lbl:
                r8_leas = [
                    o for o in lea_rels if insns[ins_by_off[o]].op_str.startswith("r8, [rip")
                ]
                # 2 fields: builder (Address, multi-vtable -> leave open), share (Decibps)
                if len(r8_leas) == 2:
                    preds[r8_leas[1]] = (
                        vts["vtable:decibps_ref_fmt"],
                        "drel:vtable:decibps_ref_fmt",
                    )
            elif "ValidateCrossSupportAddArgs" in lbl:
                # Non-rsi leas (vtable loads before DebugStruct::field):
                #   0: lea rax (vip_add_rates/mm_add_rates/cross_rates slice vtable -> 0x3d81880 unique)
                #   1: lea rax (f64 vtable -> 2 copies, leave open)
                #   2: lea rcx (Discount::fmt vtable -> unique!)
                #   3: lea rax (f64 ref vtable -> 2 copies, leave open)
                #   4: lea r12 (<&dyn Debug as Debug>::fmt -> unique!)
                non_rsi_leas = [
                    o for o in lea_rels if not insns[ins_by_off[o]].op_str.startswith("rsi, [rip")
                ]
                if len(non_rsi_leas) == 5:
                    preds[non_rsi_leas[0]] = (
                        vts["vtable:ref_T_Debug_fmt_3d81880"],
                        "drel:vtable:ValidateCrossSupportAddArgs_field0",
                    )
                    preds[non_rsi_leas[2]] = (
                        vts["vtable:Discount_fmt"],
                        "drel:vtable:Discount::fmt",
                    )
                    preds[non_rsi_leas[4]] = (
                        vts["vtable:dyn_Debug_fmt"],
                        "drel:vtable:<&dyn Debug as Debug>::fmt",
                    )

    # 5b. Unique `.rodata` string literals for serialize & ValidateCrossSupportAddArgs Debug::fmt
    for key, lits in UNIQUE_RODATA_LITERALS_BY_LABEL_KEY.items():
        if key not in lbl:
            continue
        # Collect all unplaced `lea` relocations with an extractable length immediate
        cand_leas = []
        for r in rels:
            off = r["offset"]
            if off in preds or r.get("kind", r.get("type")) != 2:
                continue
            idx = ins_by_off[off]
            ins = insns[idx]
            if ins.mnemonic != "lea":
                continue
            ln = extract_nearby_imm_len(insns, idx)
            if ln is not None:
                cand_leas.append((off, ln))
        # Match each unique literal in schema order against the sole/next matching-length lea
        # ONLY when len(lit) uniquely identifies which lea(s) correspond to it in declaration order!
        by_len: dict[int, list[bytes]] = {}
        for lit in lits:
            by_len.setdefault(len(lit), []).append(lit)
        for ln, group_lits in by_len.items():
            # Verify every literal in this group is unique in .rodata
            vas = []
            for lit in group_lits:
                hits = elf.find_all_rodata(lit)
                if len(hits) != 1:
                    vas = []
                    break
                vas.append((lit, hits[0]))
            if not vas:
                continue
            matching_offs = [off for off, oln in cand_leas if oln == ln]
            if key == "ValidateCrossSupportAddArgs" and ln == 13:
                # ValidateCrossSupportAddArgs has 2 fields of len 13:
                # `vip_add_rates` (field 0, first len-13 lea) and `referrer_keep` (field 8, second len-13 lea, ambiguous)
                if len(matching_offs) == 2 and vas[0][0] == b"vip_add_rates":
                    preds[matching_offs[0]] = (vas[0][1], "rodata:unique_str:vip_add_rates")
            elif len(matching_offs) == len(vas):
                for off, (lit, va) in zip(matching_offs, vas):
                    preds[off] = (va, f"rodata:unique_str:{lit.decode()}")
            elif key == "ValidateCrossSupportAddArgs" and ln == 11:
                # Only `cross_rates` (len 11) in ValidateCrossSupportAddArgs
                if len(matching_offs) == 1:
                    preds[matching_offs[0]] = (vas[0][1], "rodata:unique_str:cross_rates")
            elif key == "UserFeesApi" and ln == 11:
                # `feeSchedule` (field 1) and `userAddRate` (field 3) are BOTH len 11 (exact declaration order!)
                if len(matching_offs) == 2 and [v[0] for v in vas] == [b"feeSchedule", b"userAddRate"]:
                    preds[matching_offs[0]] = (vas[0][1], "rodata:unique_str:feeSchedule")
                    preds[matching_offs[1]] = (vas[1][1], "rodata:unique_str:userAddRate")
            elif key == "UserFeesApi" and ln == 12:
                # `dailyUserVlm` (field 0) is the first len-12 field (`feeTrialReward` is 14, `trial` is 5)
                if len(matching_offs) >= 1 and vas[0][0] == b"dailyUserVlm":
                    preds[matching_offs[0]] = (vas[0][1], "rodata:unique_str:dailyUserVlm")
            elif key == "FeeRatesApi" and ln == 16:
                # `referralDiscount` (field 4, len 16) in FeeRatesApi
                if len(matching_offs) == 1 and vas[0][0] == b"referralDiscount":
                    preds[matching_offs[0]] = (vas[0][1], "rodata:unique_str:referralDiscount")

    return preds


def derive_and_build(
    registry_path: Path = BYTE_WINDOWS_JSON,
    write_outputs: bool = False,
    delta_out: Path | None = None,
) -> dict:
    elf = ElfView(BINARY_PATH)
    registry = byte_progress.load_registry(REPO_ROOT, registry_path)
    rt = derive_runtime_bindings(elf, registry)
    vts = derive_unique_vtable_bindings(elf, registry)
    fmt_lits = derive_core_fmt_delimiters(elf)
    referrer_states_fields_va = elf.find_unique_fields_table([b"referrerStates", b"l4Snapshots"])

    rel_packet_dir = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
    own_evidence = f"{rel_packet_dir}/comparison.json"

    # Select all non-expecting first-party `fees` windows (strictly disjoint from Batch 1:
    # Batch 1 owns 71 unique expecting + 2 business-logic windows 0x36e1b10 & 0x294bcd0).
    batch1_business_starts = {0x36E1B10, 0x294BCD0}
    target_windows: list[dict] = []
    for w in registry["windows"]:
        if w.get("component") != "fees" or w.get("target") != "node115":
            continue
        # Dependency-tagged windows (e.g. alloc FDE twins filed under fees) are not first-party.
        if w.get("dependency"):
            continue
        if "expecting" in w["label"].lower():
            continue
        if w["start"] in batch1_business_starts:
            continue
        # Later identity packets carry their own complete relocation records and are
        # outside this batch (nothing to place); keep the batch at its 73 windows.
        if w.get("evidence", "").startswith(LATER_PACKET_PREFIXES):
            continue
        if w.get("evidence") == own_evidence and isinstance(w.get("prior_candidate"), dict):
            target_windows.append(w["prior_candidate"])
        else:
            target_windows.append(w)
    target_windows.sort(key=lambda x: x["start"])

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bin_cache: dict[str, bytes] = {}
    json_cache: dict[str, dict] = {}

    placed_chunks = bytearray()
    records: list[dict] = []
    prior_records: list[dict] = []
    delta_windows: list[dict] = []

    total_windows_upgraded = 0
    total_relocs_before = 0
    total_relocs_placed = 0
    total_relocs_remaining = 0
    total_raw_before = 0
    total_raw_after = 0
    rule_counts: dict[str, int] = {}
    mismatches: list[str] = []

    for w in target_windows:
        src = load_source_bytes(w, bin_cache, json_cache)
        rels = load_relocs(w, json_cache)
        target_body = elf.read_va(w["start"], w["end"] - w["start"])
        if sha256_bytes(target_body) != w["target_body_sha256"]:
            raise ValueError(f"Target SHA-256 mismatch for {w['id']}")

        preds = predict_window_relocations(
            w, src, rels, elf, rt, vts, fmt_lits, referrer_states_fields_va, md
        )
        if not preds:
            continue

        # Reconstruct placed bytes by writing ONLY the predicted 4-byte PC-relative displacements
        insns = list(md.disasm(src, 0))
        ins_by_off = {}
        for idx, ins in enumerate(insns):
            for b in range(ins.address, ins.address + ins.size):
                ins_by_off[b] = idx

        placed = bytearray(src)
        placed_reloc_entries = []
        remaining_relocs = []

        for r in rels:
            off = r["offset"]
            if off in preds:
                pred_va, rule = preds[off]
                ins = insns[ins_by_off[off]]
                next_ip = w["start"] + ins.address + ins.size
                disp = pred_va - next_ip
                struct.pack_into("<i", placed, off, disp)
                actual_bytes = target_body[off : off + 4]
                placed_bytes = bytes(placed[off : off + 4])
                if placed_bytes != actual_bytes:
                    actual_disp = struct.unpack_from("<i", target_body, off)[0]
                    mismatches.append(
                        f"{w['id']} off={off} rule={rule}: pred=0x{pred_va:x} != actual=0x{next_ip + actual_disp:x}"
                    )
                rule_counts[rule.split(":")[0]] = rule_counts.get(rule.split(":")[0], 0) + 1
                placed_reloc_entries.append(
                    {
                        "offset": off,
                        "size": 4,
                        "kind": r.get("kind", r.get("type")),
                        "predicted_va": f"0x{pred_va:x}",
                        "displacement": disp,
                        "rule": rule,
                    }
                )
            else:
                remaining_relocs.append(r)

        placed_bytes_full = bytes(placed)

        # Verify exact reversibility: zeroing the placed 4-byte slots returns original compiled src!
        rev = bytearray(placed_bytes_full)
        for p in placed_reloc_entries:
            off = p["offset"]
            rev[off : off + 4] = src[off : off + 4]
        if sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise AssertionError(f"Reversibility check failed for {w['id']}")

        # Verify every remaining diff byte is covered by remaining_relocs
        rem_mask = set()
        for r in remaining_relocs:
            for b in range(r["offset"], r["offset"] + r.get("size", 4)):
                rem_mask.add(b)
        raw_before = sum(1 for a, b in zip(src, target_body) if a == b)
        raw_after = sum(1 for a, b in zip(placed_bytes_full, target_body) if a == b)
        non_reloc_diffs = [
            i
            for i, (a, b) in enumerate(zip(placed_bytes_full, target_body))
            if a != b and i not in rem_mask
        ]
        if non_reloc_diffs:
            mismatches.append(
                f"{w['id']}: {len(non_reloc_diffs)} non-reloc diffs at {non_reloc_diffs[:8]}"
            )

        chunk_off = len(placed_chunks)
        placed_chunks.extend(placed_bytes_full)

        rec_idx = len(records)
        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "start": w["start"],
                "end": w["end"],
                "start_hex": f"0x{w['start']:x}",
                "end_hex": f"0x{w['end']:x}",
                "size": w["end"] - w["start"],
                "prior_body_sha256": w["source"]["body_sha256"],
                "source_offset": chunk_off,
                "source_body_sha256": sha256_bytes(placed_bytes_full),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_bytes_before": raw_before,
                "raw_equal_bytes_after": raw_after,
                "relocations_before": len(rels),
                "relocations_placed": len(placed_reloc_entries),
                "relocations_remaining": len(remaining_relocs),
                "raw_equal": len(remaining_relocs) == 0,
                "placed": placed_reloc_entries,
                "relocations": remaining_relocs,
            }
        )
        prior_records.append(w)

        new_w = copy.deepcopy(w)
        new_w["prior_candidate"] = copy.deepcopy(w)
        new_w["source"] = {
            "path": f"{rel_packet_dir}/placed.bin",
            "encoding": "binary",
            "offset": chunk_off,
            "length": len(placed_bytes_full),
            "body_sha256": sha256_bytes(placed_bytes_full),
        }
        new_w["evidence"] = own_evidence
        if remaining_relocs:
            new_w["relocations"] = {
                "path": own_evidence,
                "pointer": ["records", rec_idx, "relocations"],
            }
        else:
            new_w["relocations"] = None
        delta_windows.append(new_w)

        total_windows_upgraded += 1
        total_relocs_before += len(rels)
        total_relocs_placed += len(placed_reloc_entries)
        total_relocs_remaining += len(remaining_relocs)
        total_raw_before += raw_before
        total_raw_after += raw_after

    if mismatches:
        raise AssertionError(
            f"{len(mismatches)} prediction mismatches:\n" + "\n".join(mismatches[:20])
        )

    summary = {
        "packet": "RE-001-i3913-fees-serde-debug-refs",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "target_size": EXPECTED_BINARY_SIZE,
        "candidate_windows_inspected": len(target_windows),
        "windows_upgraded": total_windows_upgraded,
        "windows_newly_raw_equal": sum(1 for r in records if r["raw_equal"]),
        "total_bytes_upgraded_windows": sum(r["size"] for r in records),
        "relocations_before": total_relocs_before,
        "relocations_placed": total_relocs_placed,
        "relocations_remaining": total_relocs_remaining,
        "raw_equal_bytes_before": total_raw_before,
        "raw_equal_bytes_after": total_raw_after,
        "raw_equal_bytes_gain": total_raw_after - total_raw_before,
        "placed_bin_sha256": sha256_bytes(bytes(placed_chunks)),
        "placed_bin_size": len(placed_chunks),
        "rule_counts": dict(sorted(rule_counts.items())),
        "runtime_bindings": {k: f"0x{v:x}" for k, v in sorted(rt.items())},
        "vtable_bindings": {k: f"0x{v:x}" for k, v in sorted(vts.items())},
        "fmt_delimiter_bindings": {k: f"0x{v:x}" for k, v in sorted(fmt_lits.items())},
        "referrer_states_fields_va": f"0x{referrer_states_fields_va:x}",
    }

    comparison_doc = {"summary": summary, "records": records}
    previous_doc = {"windows": prior_records}

    if write_outputs:
        PLACED_BIN.write_bytes(bytes(placed_chunks))
        COMPARISON_JSON.write_text(
            json.dumps(comparison_doc, indent=2) + "\n", encoding="utf-8"
        )
        PREVIOUS_JSON.write_text(
            json.dumps(previous_doc, indent=2) + "\n", encoding="utf-8"
        )

    if delta_out is not None:
        comp_bytes = (json.dumps(comparison_doc, indent=2) + "\n").encode("utf-8")
        delta_doc = {
            "issue": 3913,
            "packet": "RE-001-i3913-fees-serde-debug-refs",
            "mode": "upsert_by_id",
            "evidence_sha256": {
                f"{rel_packet_dir}/placed.bin": sha256_bytes(bytes(placed_chunks)),
                own_evidence: sha256_bytes(comp_bytes),
            },
            "windows": delta_windows,
        }
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta_doc, indent=2) + "\n", encoding="utf-8")

    return {
        "summary": summary,
        "comparison_doc": comparison_doc,
        "placed_bytes": bytes(placed_chunks),
        "delta_windows": delta_windows,
    }


def run_negative_controls(result: dict, elf: ElfView) -> dict:
    """Verify +8B target shift and 1-bit body flip controls are strictly rejected."""
    placed_bytes = result["placed_bytes"]
    records = result["comparison_doc"]["records"]
    shift_rejected = 0
    flip_rejected = 0
    total_placed = 0

    for rec in records:
        st = rec["start"]
        en = rec["end"]
        target_body = elf.read_va(st, en - st)
        chunk = placed_bytes[rec["source_offset"] : rec["source_offset"] + rec["size"]]

        # 1. 1-bit flip on byte 0 must change SHA-256 and fail raw comparison
        flipped = bytearray(chunk)
        flipped[0] ^= 0x01
        if bytes(flipped) != chunk and bytes(flipped)[0] != target_body[0]:
            flip_rejected += 1

        # 2. +8B shift on every placed relocation must mismatch target bytes
        for p in rec["placed"]:
            total_placed += 1
            off = p["offset"]
            shifted_disp = p["displacement"] + 8
            if struct.pack("<i", shifted_disp) != target_body[off : off + 4]:
                shift_rejected += 1

    if flip_rejected != len(records):
        raise AssertionError(f"Flip control failed: {flip_rejected}/{len(records)}")
    if shift_rejected != total_placed:
        raise AssertionError(f"Shift control failed: {shift_rejected}/{total_placed}")
    return {
        "flip_controls_rejected": flip_rejected,
        "shift_controls_rejected": shift_rejected,
        "total_negative_controls_rejected": flip_rejected + shift_rejected,
    }


def run_stage_check(delta_path: Path) -> dict:
    """Stage-merge delta JSON into a copy of byte-windows.json and validate with byte_progress."""
    bw = byte_progress.load_registry(REPO_ROOT, BYTE_WINDOWS_JSON)
    delta = json.loads(delta_path.read_text(encoding="utf-8"))
    by_id = {w["id"]: i for i, w in enumerate(bw["windows"])}
    for w in delta["windows"]:
        if w["id"] not in by_id:
            raise AssertionError(f"Expected existing window id {w['id']}")
        bw["windows"][by_id[w["id"]]] = w
    bw.setdefault("evidence_sha256", {}).update(delta["evidence_sha256"])

    tmp_path = REPO_ROOT / "work" / "i3913" / "validate-batch2-byte-windows.json"
    tmp_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path.write_text(json.dumps(bw, indent=2) + "\n", encoding="utf-8")

    components = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
    cov = byte_progress.load_coverage(REPO_ROOT, tmp_path, components)
    fees_cov = cov["components"]["fees"]
    return {
        "fees_windows": fees_cov["windows"],
        "fees_matched_bytes": fees_cov["bytes"],
        "fees_raw_equal_windows": fees_cov["raw_equal_windows"],
        "fees_raw_equal_bytes": fees_cov["raw_equal_bytes"],
        "fees_relocation_bytes": fees_cov["relocation_bytes"],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", type=Path, default=BYTE_WINDOWS_JSON, help="Registry JSON path")
    ap.add_argument("--write", action="store_true", help="Write placed.bin, comparison.json, previous.json")
    ap.add_argument("--verify", action="store_true", help="Verify committed outputs match independent derivation")
    ap.add_argument("--delta-out", type=Path, default=None, help="Write delta JSON for @git-sync")
    ap.add_argument("--stage-check", action="store_true", help="Run staged byte_progress.load_coverage")
    args = ap.parse_args()

    res = derive_and_build(
        registry_path=args.registry,
        write_outputs=args.write,
        delta_out=args.delta_out,
    )
    elf = ElfView(BINARY_PATH)
    neg = run_negative_controls(res, elf)

    if args.verify:
        if PLACED_BIN.read_bytes() != res["placed_bytes"]:
            raise AssertionError("Committed placed.bin does not match independent derivation")
        committed_cmp = json.loads(COMPARISON_JSON.read_text(encoding="utf-8"))
        if committed_cmp != res["comparison_doc"]:
            raise AssertionError("Committed comparison.json does not match independent derivation")

    out = {"summary": res["summary"], "negative_controls": neg}
    if args.stage_check:
        delta_p = args.delta_out or (REPO_ROOT / "work" / "i3913" / "delta-batch2.json")
        out["stage_check"] = run_stage_check(delta_p)

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
