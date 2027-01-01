#!/usr/bin/env python3
"""Independently predict and place relocations for 73 node #115 `fees` windows
(71 unique Visitor::expecting FDEs + 2 business-logic FDEs: 0x36e1b10 and 0x294bcd0).

Zero byte transplantation: starts from the archived rustc +1.95.0 compiled object
bytes (`prior_candidate`), independently resolves each relocation target VA from
node #115 `.rodata`, `.data.rel.ro`, `.got`, `.rela.dyn`, and `.text` FDE anchors
before inspecting any measured caller's displacement, writes only the four-byte
PC-relative relocation fields, and checks both exact raw-equal identity against
node #115 (`relocations = []`) and exact byte-for-byte reversal back to the
original compiler bytes.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from verify_packets import parse_manifest  # noqa: E402
from elf_index import sections  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

PLACED_BIN = PACKET_DIR / "placed.bin"
COMPARISON_JSON = PACKET_DIR / "comparison.json"
PREVIOUS_JSON = PACKET_DIR / "previous.json"

EXPECTING_RE = re.compile(r"Visitor::expecting\s*\(([^)]+)\)")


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
        self.ro_bytes = self.data[
            self.rodata["offset"] : self.rodata["offset"] + self.rodata["size"]
        ]
        # Parse R_X86_64_RELATIVE (kind 8) entries from .rela.dyn
        reladyn = self.secs[".rela.dyn"]
        self.rel_map: dict[int, int] = {}
        for off in range(reladyn["offset"], reladyn["offset"] + reladyn["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.data, off)
            if (r_info & 0xFFFFFFFF) == 8:
                self.rel_map[r_off] = r_add

    def read_va(self, va: int, length: int) -> bytes:
        for s in self.secs.values():
            if s["address"] <= va and va + length <= s["address"] + s["size"]:
                off = s["offset"] + va - s["address"]
                return self.data[off : off + length]
        raise ValueError(f"VA range 0x{va:x}+{length} outside sections")

    def section_of(self, va: int) -> str | None:
        for name, s in self.secs.items():
            if s["address"] <= va < s["address"] + s["size"]:
                return name
        return None

    def find_expecting_rodata(self, needle: bytes) -> list[int]:
        """Find standalone expecting literal occurrences in .rodata.

        Excludes visit_seq error strings (`<needle> with N elements`) and
        prefix collisions (`struct StakeDiscount` inside `struct StakeDiscountTiers`).
        """
        hits: list[int] = []
        pos = 0
        while True:
            idx = self.ro_bytes.find(needle, pos)
            if idx == -1:
                break
            after = self.ro_bytes[idx + len(needle) : idx + len(needle) + 6]
            if not after.startswith(b" with ") and not after.startswith(b"Tiers"):
                hits.append(self.rodata["address"] + idx)
            pos = idx + 1
        return hits

    def find_all_rodata(self, needle: bytes) -> list[int]:
        hits: list[int] = []
        pos = 0
        while True:
            idx = self.ro_bytes.find(needle, pos)
            if idx == -1:
                break
            hits.append(self.rodata["address"] + idx)
            pos = idx + 1
        return hits

    def find_locations(self, file_path: bytes, line: int, col: int) -> list[int]:
        """Scan .data.rel.ro + .rela.dyn for core::panic::Location structs."""
        locs: list[int] = []
        base = self.drel["address"]
        end = base + self.drel["size"] - 24
        for va in range(base, end, 8):
            ptr = self.rel_map.get(va)
            if not ptr or self.section_of(ptr) != ".rodata":
                continue
            flen, ln, cl = struct.unpack_from("<QII", self.read_va(va + 8, 16), 0)
            if flen == len(file_path) and ln == line and cl == col:
                if self.read_va(ptr, flen) == file_path:
                    locs.append(va)
        return sorted(locs)

    def find_got_slots_for_target(self, target_va: int) -> list[int]:
        g_start = self.got["address"]
        g_end = g_start + self.got["size"]
        return sorted(
            va for va, dst in self.rel_map.items() if dst == target_va and g_start <= va < g_end
        )

    def identify_panic_bounds_check_got(self) -> tuple[int, int]:
        """Independently identify core::panicking::panic_bounds_check and its sole GOT slot.

        Searches .rodata for Rust 1.95's compact fmt::Arguments template
        `\\x20index out of bounds: the len is \\xc0\\x12 but `, finds the sole .got
        entry whose .text body directly loads that template via `lea rdi, [rip+disp32]`.
        """
        template = b"\x20index out of bounds: the len is \xc0\x12 but "
        tpl_vas = set(self.find_all_rodata(template))
        if not tpl_vas:
            raise ValueError("panic_bounds_check fmt template not found in .rodata")
        g_start = self.got["address"]
        g_end = g_start + self.got["size"]
        fde_bounds: dict[int, int] = {}
        with FDE_TSV.open("r", encoding="utf-8") as fh:
            _hdr = fh.readline()
            for line in fh:
                parts = line.strip().split("\t")
                if len(parts) >= 2:
                    fde_bounds[int(parts[0], 16)] = int(parts[1], 16)
        candidates: list[tuple[int, int]] = []
        for slot, fn_va in self.rel_map.items():
            if not (g_start <= slot < g_end) or fn_va not in fde_bounds:
                continue
            fn_end = fde_bounds[fn_va]
            if fn_end - fn_va < 7 or fn_end - fn_va > 512:
                continue
            body = self.read_va(fn_va, fn_end - fn_va)
            for i in range(len(body) - 7):
                if body[i] == 0x48 and body[i + 1] == 0x8D and body[i + 2] == 0x3D:
                    disp = struct.unpack_from("<i", body, i + 3)[0]
                    ref = fn_va + i + 7 + disp
                    if ref in tpl_vas:
                        candidates.append((slot, fn_va))
                        break
        if len(candidates) != 1:
            raise ValueError(f"Expected 1 panic_bounds_check GOT slot, found {candidates}")
        return candidates[0]

    def identify_fold_user_volumes_fdes_and_bug_log_got(
        self, raw_loc: int, scaled_loc: int
    ) -> tuple[list[int], int, int]:
        """Independently identify the 565 B fold_user_volumes CGU FDEs and bug_log GOT slot.

        Scans work/index/node-115-fde.tsv for all 565-byte .text FDEs whose
        RIP-relative LEAs reference both `l1/src/raw_vlm.rs:17:21` and
        `l1/src/scaled_vlm.rs:16:21`, then extracts the unique `bug_log` GOT slot
        called immediately after those `Location` loads.
        """
        fold_fdes: list[int] = []
        bug_slots: set[int] = set()
        with FDE_TSV.open("r", encoding="utf-8") as fh:
            _hdr = fh.readline()
            for line in fh:
                parts = line.strip().split("\t")
                if len(parts) < 2:
                    continue
                st = int(parts[0], 16)
                en = int(parts[1], 16)
                if en - st != 565:
                    continue
                if self.section_of(st) != ".text":
                    continue
                body = self.read_va(st, 565)
                found_raw = False
                found_scaled = False
                for i in range(len(body) - 7):
                    if body[i] == 0x48 and body[i + 1] == 0x8D and body[i + 2] == 0x35:
                        disp = struct.unpack_from("<i", body, i + 3)[0]
                        ref = st + i + 7 + disp
                        if ref == raw_loc:
                            found_raw = True
                        elif ref == scaled_loc:
                            found_scaled = True
                        if ref in (raw_loc, scaled_loc):
                            # Look ahead within 16 bytes for `ff 15 disp32` (GOT call to bug_log)
                            for j in range(i + 7, min(i + 20, len(body) - 6)):
                                if body[j] == 0xFF and body[j + 1] == 0x15:
                                    gdisp = struct.unpack_from("<i", body, j + 2)[0]
                                    bug_slots.add(st + j + 6 + gdisp)
                                    break
                if found_raw and found_scaled:
                    fold_fdes.append(st)
        fold_fdes.sort()
        if len(fold_fdes) != 2:
            raise ValueError(f"Expected 2 fold_user_volumes 565B FDEs, found {[hex(x) for x in fold_fdes]}")
        if len(bug_slots) != 1:
            raise ValueError(f"Expected 1 bug_log GOT slot, found {[hex(x) for x in bug_slots]}")
        bug_slot = next(iter(bug_slots))
        bug_target = self.rel_map.get(bug_slot)
        if not bug_target or self.section_of(bug_target) != ".text":
            raise ValueError(f"bug_log GOT slot 0x{bug_slot:x} does not point to .text")
        return fold_fdes, bug_slot, bug_target


def load_relocations(window: dict) -> list[dict]:
    ref = window.get("relocations")
    if not ref:
        return []
    data = json.loads((REPO_ROOT / ref["path"]).read_text(encoding="utf-8"))
    val = data
    for key in ref["pointer"]:
        val = val[key]
    return val if isinstance(val, list) else [val]


def load_source_bytes(window: dict) -> bytes:
    raw = (REPO_ROOT / window["source"]["path"]).read_bytes()
    if window["source"].get("encoding") == "hex":
        raw = bytes.fromhex(raw.decode("ascii"))
    off = window["source"].get("offset", 0)
    length = window["source"].get("length", window["end"] - window["start"])
    body = raw[off : off + length]
    if sha256_bytes(body) != window["source"]["body_sha256"]:
        raise ValueError(f"Prior source SHA-256 mismatch for {window['id']}")
    return body


def encode_pc_rel32(func_start: int, rel_offset: int, addend: int, target_va: int) -> bytes:
    disp = target_va + addend - (func_start + rel_offset)
    if not (-0x80000000 <= disp <= 0x7FFFFFFF):
        raise ValueError(f"PC32 displacement out of range: {disp}")
    return struct.pack("<i", disp)


def run_build(registry_path: Path, write: bool, delta_path: Path | None) -> dict:
    elf = ElfView(BINARY_PATH)
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    # Step 1: Independent target-level anchors derived BEFORE reading any measured window's displacements.
    fees_loc_vas = elf.find_locations(b"l1/src/fees/fees.rs", 259, 57)
    if len(fees_loc_vas) != 1:
        raise ValueError(f"Expected unique Location for l1/src/fees/fees.rs:259:57, got {fees_loc_vas}")
    fees_loc_va = fees_loc_vas[0]

    ntl_loc_vas = elf.find_locations(b"l1/src/qtys/impl_ntl.rs", 682, 1)
    if len(ntl_loc_vas) != 4:
        raise ValueError(f"Expected 4 CGU Location copies for l1/src/qtys/impl_ntl.rs:682:1, got {ntl_loc_vas}")

    raw_vlm_locs = elf.find_locations(b"l1/src/raw_vlm.rs", 17, 21)
    scaled_vlm_locs = elf.find_locations(b"l1/src/scaled_vlm.rs", 16, 21)
    if len(raw_vlm_locs) != 1 or len(scaled_vlm_locs) != 1:
        raise ValueError(f"Unexpected raw/scaled vlm Locations: {raw_vlm_locs}, {scaled_vlm_locs}")

    pbc_slot, pbc_fn = elf.identify_panic_bounds_check_got()
    fold_fdes, bug_slot, bug_fn = elf.identify_fold_user_volumes_fdes_and_bug_log_got(
        raw_vlm_locs[0], scaled_vlm_locs[0]
    )

    # Step 2: Select all `fees` Visitor::expecting windows and the 2 existing business-logic windows.
    sys.path.insert(0, str(REPO_ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before  # the owners of the day these records were made
    fees_windows = [
        w
        for w in before(registry["windows"])
        if w.get("component") == "fees" and "dependency" not in w
    ]
    selected = [
        w
        for w in fees_windows
        if "expecting" in w["label"].lower() or w["start"] in (0x36E1B10, 0x294BCD0)
    ]
    selected.sort(key=lambda w: w["start"])

    placed_chunks: list[bytes] = []
    placed_offset = 0
    records: list[dict] = []
    previous_entries: list[dict] = []
    ambiguous_open: list[dict] = []
    delta_windows: list[dict] = []

    total_before_raw = 0
    total_after_raw = 0
    total_bytes = 0
    total_placed_fields = 0
    controls_checked = 0

    for w in selected:
        start, end = w["start"], w["end"]
        length = end - start
        prior_body = load_source_bytes(w)
        prior_rels = load_relocations(w)
        target_body = elf.read_va(start, length)
        if sha256_bytes(target_body) != w["target_body_sha256"]:
            raise ValueError(f"Target body SHA-256 mismatch for {w['id']}")

        before_cmp = byte_progress.compare(prior_body, target_body, prior_rels)
        if not before_cmp["relocation_qualified"]:
            raise ValueError(f"Prior window {w['id']} not relocation-qualified")

        placements: list[dict] = []
        negative_controls: list[dict] = []

        if "expecting" in w["label"].lower():
            m = EXPECTING_RE.search(w["label"])
            if not m:
                raise ValueError(f"Cannot parse expecting string from label: {w['label']}")
            needle = m.group(1).encode("utf-8")
            # Confirm compiler object's mov edx, imm32 length matches needle length!
            if len(prior_body) != 25 or prior_body[18] != 0xBA:
                raise ValueError(f"Unexpected expecting body shape in {w['id']}")
            compiled_len = struct.unpack_from("<I", prior_body, 19)[0]
            if compiled_len != len(needle):
                raise ValueError(
                    f"Compiled mov edx length {compiled_len} != {len(needle)} for {w['id']}"
                )
            standalone_hits = elf.find_expecting_rodata(needle)
            all_hits = elf.find_all_rodata(needle)
            if len(standalone_hits) != 1:
                ambiguous_open.append(
                    {
                        "id": w["id"],
                        "start": start,
                        "end": end,
                        "label": w["label"],
                        "needle": needle.decode("utf-8"),
                        "standalone_candidates": [hex(x) for x in standalone_hits],
                        "reason": "multiple standalone .rodata copies; left unplaced to avoid locality guessing",
                    }
                )
                continue
            target_va = standalone_hits[0]
            rel = prior_rels[0]
            placements.append(
                {
                    "offset": rel["offset"],
                    "kind": rel["kind"],
                    "addend": rel["addend"],
                    "target_va": target_va,
                    "target_hex": hex(target_va),
                    "basis": f"unique standalone .rodata expecting literal {needle.decode('utf-8')!r} (len={len(needle)})",
                    "other_rodata_occurrences": [hex(x) for x in all_hits if x != target_va],
                }
            )
            # Negative controls: every excluded 'with' / prefix occurrence must fail!
            for alt_va in all_hits:
                if alt_va != target_va:
                    alt_buf = bytearray(prior_body)
                    alt_buf[rel["offset"] : rel["offset"] + 4] = encode_pc_rel32(
                        start, rel["offset"], rel["addend"], alt_va
                    )
                    alt_cmp = byte_progress.compare(bytes(alt_buf), target_body, [])
                    if alt_cmp["raw_equal"]:
                        raise ValueError(f"Negative control unexpectedly matched for {w['id']} at {hex(alt_va)}")
                    negative_controls.append(
                        {
                            "kind": "excluded_rodata_copy",
                            "alt_target_hex": hex(alt_va),
                            "raw_equal": False,
                            "diff_count": len(alt_cmp["raw_difference_offsets"]),
                        }
                    )
                    controls_checked += 1

        elif start == 0x36E1B10:
            # 2 relocations: offset 93 -> fees.rs:259:57 Location, offset 109 -> panic_bounds_check GOT
            rel_by_off = {r["offset"]: r for r in prior_rels}
            if set(rel_by_off) != {93, 109}:
                raise ValueError(f"Unexpected relocation offsets in 0x36e1b10: {prior_rels}")
            placements.append(
                {
                    "offset": 93,
                    "kind": rel_by_off[93]["kind"],
                    "addend": rel_by_off[93]["addend"],
                    "target_va": fees_loc_va,
                    "target_hex": hex(fees_loc_va),
                    "basis": "unique .data.rel.ro core::panic::Location for l1/src/fees/fees.rs:259:57",
                }
            )
            placements.append(
                {
                    "offset": 109,
                    "kind": rel_by_off[109]["kind"],
                    "addend": rel_by_off[109]["addend"],
                    "target_va": pbc_slot,
                    "target_hex": hex(pbc_slot),
                    "got_target_hex": hex(pbc_fn),
                    "basis": "unique .got slot for core::panicking::panic_bounds_check (anchored via std message piece)",
                }
            )

        elif start == 0x294BCD0:
            # 3 relocations: offset 73 -> fold_user_volumes (nearest of 2), offset 104 -> impl_ntl.rs:682:1 (nearest of 4), offset 110 -> bug_log GOT
            rel_by_off = {r["offset"]: r for r in prior_rels}
            if set(rel_by_off) != {73, 104, 110}:
                raise ValueError(f"Unexpected relocation offsets in 0x294bcd0: {prior_rels}")
            nearest_fold = min(fold_fdes, key=lambda va: abs(va - start))
            nearest_ntl_loc = min(ntl_loc_vas, key=lambda va: abs(va - start))
            placements.append(
                {
                    "offset": 73,
                    "kind": rel_by_off[73]["kind"],
                    "addend": rel_by_off[73]["addend"],
                    "target_va": nearest_fold,
                    "target_hex": hex(nearest_fold),
                    "candidates_hex": [hex(x) for x in fold_fdes],
                    "basis": "nearest 565B fold_user_volumes FDE referencing l1/src/raw_vlm.rs:17:21 and l1/src/scaled_vlm.rs:16:21",
                }
            )
            placements.append(
                {
                    "offset": 104,
                    "kind": rel_by_off[104]["kind"],
                    "addend": rel_by_off[104]["addend"],
                    "target_va": nearest_ntl_loc,
                    "target_hex": hex(nearest_ntl_loc),
                    "candidates_hex": [hex(x) for x in ntl_loc_vas],
                    "basis": "nearest CGU .data.rel.ro core::panic::Location for l1/src/qtys/impl_ntl.rs:682:1",
                }
            )
            placements.append(
                {
                    "offset": 110,
                    "kind": rel_by_off[110]["kind"],
                    "addend": rel_by_off[110]["addend"],
                    "target_va": bug_slot,
                    "target_hex": hex(bug_slot),
                    "got_target_hex": hex(bug_fn),
                    "basis": "unique .got slot for bug_log verified from fold_user_volumes overflow sites",
                }
            )
            # Negative controls: swap to sibling CGU fold FDE and each sibling Location copy!
            for alt_fold in fold_fdes:
                if alt_fold != nearest_fold:
                    alt_buf = bytearray(prior_body)
                    for pl in placements:
                        tva = alt_fold if pl["offset"] == 73 else pl["target_va"]
                        alt_buf[pl["offset"] : pl["offset"] + 4] = encode_pc_rel32(
                            start, pl["offset"], pl["addend"], tva
                        )
                    alt_cmp = byte_progress.compare(bytes(alt_buf), target_body, [])
                    if alt_cmp["raw_equal"]:
                        raise ValueError("Sibling fold_user_volumes FDE unexpectedly matched!")
                    negative_controls.append(
                        {
                            "kind": "sibling_cgu_callee_swap",
                            "offset": 73,
                            "alt_target_hex": hex(alt_fold),
                            "raw_equal": False,
                            "diff_count": len(alt_cmp["raw_difference_offsets"]),
                        }
                    )
                    controls_checked += 1
            for alt_loc in ntl_loc_vas:
                if alt_loc != nearest_ntl_loc:
                    alt_buf = bytearray(prior_body)
                    for pl in placements:
                        tva = alt_loc if pl["offset"] == 104 else pl["target_va"]
                        alt_buf[pl["offset"] : pl["offset"] + 4] = encode_pc_rel32(
                            start, pl["offset"], pl["addend"], tva
                        )
                    alt_cmp = byte_progress.compare(bytes(alt_buf), target_body, [])
                    if alt_cmp["raw_equal"]:
                        raise ValueError("Sibling impl_ntl Location unexpectedly matched!")
                    negative_controls.append(
                        {
                            "kind": "sibling_cgu_location_swap",
                            "offset": 104,
                            "alt_target_hex": hex(alt_loc),
                            "raw_equal": False,
                            "diff_count": len(alt_cmp["raw_difference_offsets"]),
                        }
                    )
                    controls_checked += 1

        # Apply placements onto prior compiler bytes (strictly at recorded relocation offsets!)
        placed_buf = bytearray(prior_body)
        for pl in placements:
            off = pl["offset"]
            if prior_body[off : off + 4] != b"\x00\x00\x00\x00":
                raise ValueError(f"Expected zeroed relocation field at {w['id']}+0x{off:x}")
            encoded = encode_pc_rel32(start, off, pl["addend"], pl["target_va"])
            placed_buf[off : off + 4] = encoded
            pl["encoded_hex"] = encoded.hex()

        placed_bytes = bytes(placed_buf)

        # Verify exact reversal back to archived compiler bytes!
        reversed_buf = bytearray(placed_bytes)
        for pl in placements:
            reversed_buf[pl["offset"] : pl["offset"] + 4] = b"\x00\x00\x00\x00"
        if bytes(reversed_buf) != prior_body:
            raise ValueError(f"Placement reversal failed for {w['id']}")

        # Compare placed bytes with ZERO residual relocations!
        after_cmp = byte_progress.compare(placed_bytes, target_body, [])
        if not after_cmp["raw_equal"]:
            raise ValueError(
                f"Placed window {w['id']} is not raw-equal: diffs={after_cmp['raw_difference_offsets']}"
            )

        # Shift negative control (+8 bytes on every placed target) + 1-bit flip control
        for pl in placements:
            shift_buf = bytearray(placed_bytes)
            shift_buf[pl["offset"] : pl["offset"] + 4] = encode_pc_rel32(
                start, pl["offset"], pl["addend"], pl["target_va"] + 8
            )
            scmp = byte_progress.compare(bytes(shift_buf), target_body, [])
            if scmp["raw_equal"]:
                raise ValueError(f"+8 shift unexpectedly matched in {w['id']}+0x{pl['offset']:x}")
            negative_controls.append(
                {
                    "kind": "target_plus_8_shift",
                    "offset": pl["offset"],
                    "raw_equal": False,
                    "diff_count": len(scmp["raw_difference_offsets"]),
                }
            )
            controls_checked += 1

        flip_buf = bytearray(placed_bytes)
        flip_buf[0] ^= 0x01
        fcmp = byte_progress.compare(bytes(flip_buf), target_body, [])
        if fcmp["raw_equal"]:
            raise ValueError(f"Single-bit flip unexpectedly matched in {w['id']}")
        negative_controls.append(
            {
                "kind": "single_bit_flip_offset_0",
                "raw_equal": False,
                "diff_count": len(fcmp["raw_difference_offsets"]),
            }
        )
        controls_checked += 1

        rec_idx = len(records)
        placed_sha = sha256_bytes(placed_bytes)
        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "fees",
                "start": start,
                "end": end,
                "start_hex": hex(start),
                "end_hex": hex(end),
                "bytes": length,
                "source_offset": placed_offset,
                "source_body_sha256": placed_sha,
                "prior_body_sha256": w["source"]["body_sha256"],
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_before": before_cmp["raw_equal_bytes"],
                "raw_equal_after": after_cmp["raw_equal_bytes"],
                "relocation_bytes_before": before_cmp["relocation_bytes"],
                "relocation_bytes_after": after_cmp["relocation_bytes"],
                "placed_fields": placements,
                "relocations": [],
                "negative_controls": negative_controls,
            }
        )
        previous_entries.append(copy.deepcopy(w))

        updated_w = copy.deepcopy(w)
        updated_w["source"] = {
            "path": f"research/work-items/{PACKET_DIR.name}/placed.bin",
            "encoding": "binary",
            "offset": placed_offset,
            "length": length,
            "body_sha256": placed_sha,
        }
        updated_w["source_kind"] = (
            "Rust 1.95.0 first-party fees rebuild with placed references"
        )
        updated_w["relocations"] = {
            "path": f"research/work-items/{PACKET_DIR.name}/comparison.json",
            "pointer": ["records", rec_idx, "relocations"],
        }
        updated_w["placement"] = {
            "path": f"research/work-items/{PACKET_DIR.name}/comparison.json",
            "pointer": ["records", rec_idx],
        }
        updated_w["prior_candidate"] = {
            "path": f"research/work-items/{PACKET_DIR.name}/previous.json",
            "pointer": [rec_idx],
        }
        delta_windows.append(updated_w)

        placed_chunks.append(placed_bytes)
        placed_offset += length
        total_before_raw += before_cmp["raw_equal_bytes"]
        total_after_raw += after_cmp["raw_equal_bytes"]
        total_bytes += length
        total_placed_fields += len(placements)

    placed_blob = b"".join(placed_chunks)
    # Python identifies the packet producer. Authenticate that provenance before
    # replaying it on a different interpreter. All placements were recomputed above.
    python_version = sys.version.split()[0]
    if not write:
        archived = COMPARISON_JSON.read_bytes()
        rows = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        if (sha256_bytes(archived), COMPARISON_JSON.name) not in rows:
            raise ValueError("comparison.json does not match packet manifest")
        python_version = json.loads(archived)["tool_versions"]["python"]

    comparison = {
        "schema_version": 1,
        "work_item": PACKET_DIR.name,
        "issue": 3913,
        "component": "fees",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "tool_versions": {
            "python": python_version,
            "rustc": rustc_ver,
        },
        "independent_anchors": {
            "fees_rs_259_57_location": hex(fees_loc_va),
            "panic_bounds_check_got_slot": hex(pbc_slot),
            "panic_bounds_check_target": hex(pbc_fn),
            "raw_vlm_17_21_location": hex(raw_vlm_locs[0]),
            "scaled_vlm_16_21_location": hex(scaled_vlm_locs[0]),
            "fold_user_volumes_fdes": [hex(x) for x in fold_fdes],
            "impl_ntl_682_1_locations": [hex(x) for x in ntl_loc_vas],
            "bug_log_got_slot": hex(bug_slot),
            "bug_log_target": hex(bug_fn),
        },
        "summary": {
            "windows_placed": len(records),
            "raw_equal_windows_before": 0,
            "raw_equal_windows_after": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": total_before_raw,
            "raw_equal_bytes_after": total_after_raw,
            "placed_relocations": total_placed_fields,
            "residual_relocations": 0,
            "ambiguous_windows_left_open": len(ambiguous_open),
            "negative_controls_verified": controls_checked,
            "placed_bin_sha256": sha256_bytes(placed_blob),
        },
        "ambiguous_open": ambiguous_open,
        "records": records,
    }

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    prev_bytes = (json.dumps(previous_entries, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if write:
        PLACED_BIN.write_bytes(placed_blob)
        COMPARISON_JSON.write_bytes(comp_bytes)
        PREVIOUS_JSON.write_bytes(prev_bytes)
    else:
        if PLACED_BIN.read_bytes() != placed_blob:
            raise ValueError("placed.bin does not match freshly rebuilt bytes")
        if COMPARISON_JSON.read_bytes() != comp_bytes:
            raise ValueError("comparison.json does not match freshly rebuilt output")
        if PREVIOUS_JSON.read_bytes() != prev_bytes:
            raise ValueError("previous.json does not match freshly rebuilt output")

    delta = {
        "evidence_sha256": {
            f"research/work-items/{PACKET_DIR.name}/placed.bin": sha256_bytes(placed_blob),
            f"research/work-items/{PACKET_DIR.name}/comparison.json": sha256_bytes(comp_bytes),
            f"research/work-items/{PACKET_DIR.name}/previous.json": sha256_bytes(prev_bytes),
        },
        "windows": delta_windows,
    }
    if delta_path is not None:
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Validate merged coverage via tools/byte_progress.load_coverage() using a temp file under work/i3913/!
    if write or delta_path is not None:
        merged = copy.deepcopy(registry)
        merged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: i for i, w in enumerate(merged["windows"])}
        for w in delta["windows"]:
            if w["id"] in by_id:
                merged["windows"][by_id[w["id"]]] = w
            else:
                merged["windows"].append(w)
        tmp_reg = REPO_ROOT / "work" / "i3913" / "validate-batch1-byte-windows.json"
        tmp_reg.parent.mkdir(parents=True, exist_ok=True)
        tmp_reg.write_text(json.dumps(merged, sort_keys=True) + "\n", encoding="utf-8")
        comps = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
        cov = byte_progress.load_coverage(REPO_ROOT, tmp_reg, comps)
        fees_cov = cov["components"]["fees"]
        print("Validated merged fees coverage:", json.dumps(fees_cov, sort_keys=True))

    print(json.dumps(comparison["summary"], indent=2, sort_keys=True))
    return comparison


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--registry", type=Path, default=BYTE_WINDOWS_JSON)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--delta", type=Path, default=None)
    args = parser.parse_args()
    if not args.write and not args.check:
        args.check = True
    run_build(args.registry, write=args.write, delta_path=args.delta)


if __name__ == "__main__":
    main()
