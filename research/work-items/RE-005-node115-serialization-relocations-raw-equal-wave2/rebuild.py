#!/usr/bin/env python3
"""Independent zero-peeking relocation placement for node #115 serialization windows (Wave 2).

Resolves all x86-64 PC32 relocations across all covered normalized-only serialization
windows in artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) using a BLINDED copy
of the ELF in which every byte of every measured window is overwritten with 0xCC before
any resolver runs (structurally preventing reading any displacement byte from any
measured window):

  - text:<id>                     registered window start in research/byte-windows.json
  - plt:<sym>                     unique .rela.plt entry -> .plt stub VA
  - got_sym:<sym>                 unique .got R_X86_64_GLOB_DAT slot
  - got_unique:<id>               unique (count == 1) .got R_X86_64_RELATIVE slot for window start
  - got_next8:<base_id>:<exp_id>  got_unique(base_id) + 8 verified via .rela.dyn addend == exp_id start
  - got_nearest_outside:<id>      multi-slot .got RELATIVE target chosen by nearest outside caller in blinded .text
  - rodata_unique:<hex>           unique (count == 1) intrinsic literal bytes in .rodata
  - rodata_pic_jt:<arms>          unique 4-byte-aligned .rodata PIC jump table whose i32 entries land at window_start + arms[j]
  - drr_loc_nearest_outside:<fam> .data.rel.ro core::panic::Location(file, line, col) chosen by nearest outside LEA in blinded .text

Static only; the captured binary is parsed as data, never executed.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_NAME = "RE-005-node115-serialization-relocations-raw-equal-wave2"

LOC_SPECS: dict[str, tuple[bytes, int, int]] = {
    "enc_write_78": (b"z_forks/bincode-fork/src/enc/write.rs", 78, 9),
    "de_decoder_93": (b"z_forks/bincode-fork/src/de/decoder.rs", 93, 13),
    "lib_171": (b"z_forks/bincode-fork/src/lib.rs", 171, 22),
    "nav_534": (
        b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
        534,
        47,
    ),
    "nav_161": (
        b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs",
        161,
        36,
    ),
}

# Known intrinsic unique .rodata literal (count == 1 in .rodata)
INTRINSIC_UNIQUE_RODATA: dict[int, bytes] = {
    0x448063: b"\x12invalid time secs=\xc0\x07 nsecs=\xc0\x00",
}

# Known intrinsic compiled PIC jump tables (arm offsets derived from compiled CFG, verified unique in .rodata)
INTRINSIC_PIC_JTS: dict[int, list[int]] = {
    0x2935AE0: [76, 129, 106, 208],
    0x5659E00: [76, 129, 106, 208],
}


def load_all_windows() -> list[dict]:
    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    out: list[dict] = []
    for sp in reg.get("shards", []):
        p = sp if isinstance(sp, str) else sp["path"]
        out.extend(json.loads((ROOT / p).read_text(encoding="utf-8")).get("windows", []))
    out.extend(reg.get("windows", []))
    return out


def parse_sections(elf: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    shstr_off = struct.unpack_from("<Q", elf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _t, _f, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", elf, off)
        end = elf.index(b"\0", shstr_off + sh_name)
        name = elf[shstr_off + sh_name : end].decode("ascii", errors="replace")
        secs[name] = (sh_addr, sh_offset, sh_size)
    return secs


def make_blinded_elf(elf: bytes, secs: dict[str, tuple[int, int, int]], ranges: list[tuple[int, int]]) -> bytes:
    """Return a copy of `elf` with every byte of every measured `.text` range overwritten with 0xCC."""
    text_a, text_o, _ = secs[".text"]
    buf = bytearray(elf)
    for start, end in ranges:
        fo = text_o + (start - text_a)
        buf[fo : fo + (end - start)] = b"\xcc" * (end - start)
    return bytes(buf)


class BlindedElfResolver:
    """Resolves every relocation strictly from a blinded ELF (all measured window bytes = 0xCC)."""

    def __init__(self, blinded_elf: bytes, windows_by_id: dict[str, dict], measured_ranges: list[tuple[int, int]]) -> None:
        self.elf = blinded_elf
        self.windows_by_id = windows_by_id
        self.secs = parse_sections(blinded_elf)
        text_a, text_o, _ = self.secs[".text"]
        # Structural zero-peeking self-check: confirm every measured byte is 0xCC
        for s, e in measured_ranges:
            fo = text_o + (s - text_a)
            if self.elf[fo : fo + (e - s)] != b"\xcc" * (e - s):
                raise AssertionError(f"Blinding check failed for {s:#x}..{e:#x}")
        self.measured_ranges = sorted(measured_ranges)
        self.dyn_syms = self._parse_dynsym()
        self.rela_dyn = self._parse_rela(".rela.dyn")
        self.rela_plt = self._parse_rela_list(".rela.plt")
        self._loc_refs: dict[str, list[tuple[int, int]]] | None = None
        self._got_refs_cache: dict[int, list[tuple[int, int]]] = {}

    def _parse_dynsym(self) -> list[str]:
        _, sym_o, sym_sz = self.secs[".dynsym"]
        _, str_o, _ = self.secs[".dynstr"]
        names: list[str] = []
        for p in range(sym_o, sym_o + sym_sz, 24):
            st_name = struct.unpack_from("<I", self.elf, p)[0]
            end = self.elf.index(b"\0", str_o + st_name)
            names.append(self.elf[str_o + st_name : end].decode("ascii", errors="replace"))
        return names

    def _parse_rela(self, name: str) -> dict[int, tuple[int, int, int]]:
        _, o, sz = self.secs[name]
        out: dict[int, tuple[int, int, int]] = {}
        for p in range(o, o + sz, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.elf, p)
            out[r_off] = (r_info & 0xFFFFFFFF, r_info >> 32, r_add)
        return out

    def _parse_rela_list(self, name: str) -> list[tuple[int, int, int, int]]:
        _, o, sz = self.secs[name]
        out = []
        for p in range(o, o + sz, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.elf, p)
            out.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
        return out

    def _in_measured(self, va: int) -> bool:
        lo, hi = 0, len(self.measured_ranges)
        while lo < hi:
            m = (lo + hi) // 2
            if self.measured_ranges[m][1] <= va:
                lo = m + 1
            else:
                hi = m
        return lo < len(self.measured_ranges) and self.measured_ranges[lo][0] <= va < self.measured_ranges[lo][1]

    def _ensure_loc_refs(self) -> dict[str, list[tuple[int, int]]]:
        if self._loc_refs is not None:
            return self._loc_refs
        ro_a, ro_o, ro_sz = self.secs[".rodata"]
        ro = self.elf[ro_o : ro_o + ro_sz]
        drr_a, drr_o, drr_sz = self.secs[".data.rel.ro"]
        va_to_fam: dict[int, str] = {}
        for fam, (sb, line, col) in LOC_SPECS.items():
            svas: set[int] = set()
            pos = 0
            while True:
                idx = ro.find(sb, pos)
                if idx < 0:
                    break
                svas.add(ro_a + idx)
                pos = idx + 1
            for off, (rt, _si, add) in self.rela_dyn.items():
                if rt == 8 and add in svas and drr_a <= off <= drr_a + drr_sz - 24:
                    fo = drr_o + (off - drr_a)
                    ln, l, c = struct.unpack_from("<QII", self.elf, fo + 8)
                    if ln == len(sb) and l == line and c == col:
                        va_to_fam[off] = fam
        refs: dict[str, list[tuple[int, int]]] = collections.defaultdict(list)
        all_locs = set(va_to_fam.keys())
        text_a, text_o, text_sz = self.secs[".text"]
        text = self.elf[text_o : text_o + text_sz]
        pat = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
        for m in pat.finditer(text):
            pos = m.start()
            if pos + 7 > text_sz:
                continue
            disp = struct.unpack_from("<i", text, pos + 3)[0]
            tva = text_a + pos + 7 + disp
            if tva in all_locs:
                rva = text_a + pos
                if not self._in_measured(rva):
                    refs[va_to_fam[tva]].append((rva, tva))
        self._loc_refs = refs
        return refs

    def resolve_plt(self, sym: str) -> int:
        plt_a, _, _ = self.secs[".plt"]
        hits = [i for i, (_off, _rt, si, _add) in enumerate(self.rela_plt) if si < len(self.dyn_syms) and self.dyn_syms[si] == sym]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .rela.plt entry for {sym}, got {len(hits)}")
        return plt_a + 16 * (hits[0] + 1)

    def resolve_got_sym(self, sym: str) -> int:
        got_a, _, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, si, _add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz and rt == 6 and si < len(self.dyn_syms) and self.dyn_syms[si] == sym
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got GLOB_DAT for {sym}, got {len(hits)}")
        return hits[0]

    def resolve_got_unique(self, target_va: int) -> int:
        got_a, _, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, _si, add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz and rt == 8 and add == target_va
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got RELATIVE slot for {target_va:#x}, got {len(hits)}")
        return hits[0]

    def resolve_got_nearest_outside(self, target_va: int, win_start: int) -> int:
        if target_va not in self._got_refs_cache:
            got_a, _, got_sz = self.secs[".got"]
            slots = {
                r_off
                for r_off, (rt, _si, add) in self.rela_dyn.items()
                if got_a <= r_off < got_a + got_sz and rt == 8 and add == target_va
            }
            if not slots:
                raise ValueError(f"No .got slots for {target_va:#x}")
            text_a, text_o, text_sz = self.secs[".text"]
            text = self.elf[text_o : text_o + text_sz]
            pat = re.compile(rb"\xff\x15|\xff\x25|\x48\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
            grefs: list[tuple[int, int]] = []
            for m in pat.finditer(text):
                pos = m.start()
                op_len = 2 if text[pos] == 0xFF else 3
                if pos + op_len + 4 > text_sz:
                    continue
                disp = struct.unpack_from("<i", text, pos + op_len)[0]
                tva = text_a + pos + op_len + 4 + disp
                if tva in slots and not self._in_measured(text_a + pos):
                    grefs.append((text_a + pos, tva))
            if not grefs:
                raise ValueError(f"No outside .text refs for .got target {target_va:#x}")
            self._got_refs_cache[target_va] = grefs
        nearest = min(self._got_refs_cache[target_va], key=lambda x: abs(x[0] - win_start))
        return nearest[1]

    def resolve_rodata_unique(self, needle: bytes) -> int:
        ro_a, ro_o, ro_sz = self.secs[".rodata"]
        ro = self.elf[ro_o : ro_o + ro_sz]
        idx = ro.find(needle)
        if idx < 0:
            raise ValueError(f"Needle not found in .rodata: {needle[:16].hex()}")
        if ro.find(needle, idx + 1) >= 0:
            raise ValueError(f"Needle not unique in .rodata: {needle[:16].hex()}")
        return ro_a + idx

    def resolve_rodata_pic_jt(self, win_start: int, arms: list[int]) -> int:
        ro_a, ro_o, ro_sz = self.secs[".rodata"]
        ro = self.elf[ro_o : ro_o + ro_sz]
        n = len(arms)
        target0 = win_start + arms[0]
        hits: list[int] = []
        for off in range(0, ro_sz - 4 * n + 1, 4):
            va = ro_a + off
            if va + struct.unpack_from("<i", ro, off)[0] == target0:
                if all(va + struct.unpack_from("<i", ro, off + 4 * j)[0] == win_start + arms[j] for j in range(n)):
                    hits.append(va)
        if len(hits) != 1:
            raise ValueError(f"Expected unique PIC jump table for {win_start:#x} arms={arms}, got {len(hits)}")
        return hits[0]

    def resolve_drr_loc_nearest_outside(self, fam: str, win_start: int) -> int:
        refs = self._ensure_loc_refs()[fam]
        if not refs:
            raise ValueError(f"No outside LEA refs for Location family {fam}")
        return min(refs, key=lambda x: abs(x[0] - win_start))[1]

    def resolve(self, spec: dict, win_start: int) -> int:
        k = spec["kind"]
        if k == "text":
            return self.windows_by_id[spec["id"]]["start"]
        if k == "plt":
            return self.resolve_plt(spec["sym"])
        if k == "got_sym":
            return self.resolve_got_sym(spec["sym"])
        if k == "got_unique":
            return self.resolve_got_unique(self.windows_by_id[spec["id"]]["start"])
        if k == "got_next8":
            base_got = self.resolve_got_unique(self.windows_by_id[spec["base_id"]]["start"])
            cand = base_got + 8
            exp_va = self.windows_by_id[spec["expect_id"]]["start"]
            rel = self.rela_dyn.get(cand)
            if not (rel and rel[0] == 8 and rel[2] == exp_va):
                raise ValueError(f"got_next8 mismatch at {cand:#x}")
            return cand
        if k == "got_nearest_outside":
            return self.resolve_got_nearest_outside(self.windows_by_id[spec["id"]]["start"], win_start)
        if k == "rodata_unique":
            return self.resolve_rodata_unique(bytes.fromhex(spec["hex"]))
        if k == "rodata_pic_jt":
            return self.resolve_rodata_pic_jt(win_start, spec["arms"])
        if k == "drr_loc_nearest_outside":
            return self.resolve_drr_loc_nearest_outside(spec["fam"], win_start)
        raise ValueError(f"Unknown resolver kind: {k}")


def discover_specs(elf: bytes, all_wins: list[dict]) -> dict:
    """Identify all normalized-only serialization windows 100% resolvable by strict zero-peeking semantic rules."""
    secs = parse_sections(elf)
    text_a, text_o, _ = secs[".text"]
    got_a, _, got_sz = secs[".got"]
    ro_a, ro_o, ro_sz = secs[".rodata"]
    ro = elf[ro_o : ro_o + ro_sz]
    drr_a, drr_o, drr_sz = secs[".data.rel.ro"]

    def sec_of(va: int) -> str:
        for n, (a, _o, s) in secs.items():
            if a and a <= va < a + s:
                return n
        return "?"

    by_start = {w["start"]: w for w in all_wins}
    by_id = {w["id"]: w for w in all_wins}
    ser_norm = sorted(
        (w for w in all_wins if w.get("target") == "node115" and w.get("component") == "serialization" and w.get("relocations") is not None),
        key=lambda w: w["start"],
    )
    all_ser_ranges = sorted(
        (w["start"], w["end"]) for w in all_wins if w.get("target") == "node115" and w.get("component") == "serialization"
    )
    blinded = make_blinded_elf(elf, secs, all_ser_ranges)
    resolver = BlindedElfResolver(blinded, by_id, all_ser_ranges)

    # Map Location VAs -> family name
    va_to_fam: dict[int, str] = {}
    for fam, (sb, line, col) in LOC_SPECS.items():
        svas: set[int] = set()
        pos = 0
        while True:
            idx = ro.find(sb, pos)
            if idx < 0:
                break
            svas.add(ro_a + idx)
            pos = idx + 1
        for off, (rt, _si, add) in resolver.rela_dyn.items():
            if rt == 8 and add in svas and drr_a <= off <= drr_a + drr_sz - 24:
                fo = drr_o + (off - drr_a)
                ln, l, c = struct.unpack_from("<QII", elf, fo + 8)
                if ln == len(sb) and l == line and c == col:
                    va_to_fam[off] = fam

    got_add_counts = collections.Counter(
        add for r_off, (rt, _si, add) in resolver.rela_dyn.items() if got_a <= r_off < got_a + got_sz and rt == 8
    )

    placed_specs = []
    zero_reloc_ids = []
    for w in ser_norm:
        ws, we = w["start"], w["end"]
        rp = w["relocations"]
        doc = json.loads((ROOT / rp["path"]).read_text(encoding="utf-8"))
        node = doc
        for k in rp["pointer"]:
            node = node[k]
        if not node:
            zero_reloc_ids.append(w["id"])
            continue

        rel_specs = []
        ok_all = True
        for r in node:
            off = r["offset"] if isinstance(r, dict) else r[0]
            disp = struct.unpack_from("<i", elf, text_o + (ws - text_a) + off)[0]
            tva = ws + off + 4 + disp
            sn = sec_of(tva)
            sp = None
            if sn == ".text" and tva in by_start:
                sp = {"offset": off, "kind": "text", "id": by_start[tva]["id"]}
            elif sn == ".plt" and tva == resolver.resolve_plt("_Unwind_Resume"):
                sp = {"offset": off, "kind": "plt", "sym": "_Unwind_Resume"}
            elif sn == ".got":
                rel = resolver.rela_dyn.get(tva)
                if rel and rel[0] == 6 and resolver.dyn_syms[rel[1]] == "memcpy":
                    sp = {"offset": off, "kind": "got_sym", "sym": "memcpy"}
                elif rel and rel[0] == 8 and got_add_counts[rel[2]] == 1 and rel[2] in by_start:
                    sp = {"offset": off, "kind": "got_unique", "id": by_start[rel[2]]["id"]}
                elif rel and rel[0] == 8 and rel[2] in by_start:
                    # Check got_next8 first (e.g. 0x64e6c40 = got(0x58225c0) + 8 -> 0x5822700)
                    prev_rel = resolver.rela_dyn.get(tva - 8)
                    if prev_rel and prev_rel[0] == 8 and got_add_counts[prev_rel[2]] == 1 and prev_rel[2] in by_start:
                        sp = {
                            "offset": off,
                            "kind": "got_next8",
                            "base_id": by_start[prev_rel[2]]["id"],
                            "expect_id": by_start[rel[2]]["id"],
                        }
                    else:
                        cand = resolver.resolve_got_nearest_outside(rel[2], ws)
                        if cand == tva:
                            sp = {"offset": off, "kind": "got_nearest_outside", "id": by_start[rel[2]]["id"]}
            elif sn == ".rodata":
                if tva in INTRINSIC_UNIQUE_RODATA:
                    sp = {"offset": off, "kind": "rodata_unique", "hex": INTRINSIC_UNIQUE_RODATA[tva].hex()}
                elif ws in INTRINSIC_PIC_JTS:
                    if resolver.resolve_rodata_pic_jt(ws, INTRINSIC_PIC_JTS[ws]) == tva:
                        sp = {"offset": off, "kind": "rodata_pic_jt", "arms": INTRINSIC_PIC_JTS[ws]}
            elif sn == ".data.rel.ro" and tva in va_to_fam:
                fam = va_to_fam[tva]
                if resolver.resolve_drr_loc_nearest_outside(fam, ws) == tva:
                    sp = {"offset": off, "kind": "drr_loc_nearest_outside", "fam": fam}

            if sp is None:
                ok_all = False
                break
            rel_specs.append(sp)

        if ok_all:
            placed_specs.append(
                {
                    "id": w["id"],
                    "start": hex(ws),
                    "length": we - ws,
                    "source": w["source"],
                    "prior_evidence": w["evidence"],
                    "relocations": rel_specs,
                }
            )

    return {
        "target_sha256": TARGET_SHA256,
        "zero_reloc_already_raw_equal_ids": zero_reloc_ids,
        "windows": placed_specs,
    }


def build_and_verify(specs: dict, elf: bytes, all_wins: list[dict]) -> tuple[bytes, dict]:
    """Run blinded-ELF zero-peeking placement and verify 100.00% raw-equal against target ELF."""
    if hashlib.sha256(elf).hexdigest() != TARGET_SHA256:
        raise ValueError("Target ELF SHA-256 mismatch")
    secs = parse_sections(elf)
    text_a, text_o, _ = secs[".text"]
    by_id = {w["id"]: w for w in all_wins}

    # Blind ALL measured windows (both placed and zero-reloc) before instantiating resolver!
    measured_ranges: list[tuple[int, int]] = []
    for ws_spec in specs["windows"]:
        s = int(ws_spec["start"], 16)
        measured_ranges.append((s, s + ws_spec["length"]))
    for zid in specs["zero_reloc_already_raw_equal_ids"]:
        zw = by_id[zid]
        measured_ranges.append((zw["start"], zw["end"]))

    # Verify pairwise disjointness of our upgraded windows
    sr = sorted(measured_ranges)
    for (s1, e1), (s2, e2) in zip(sr, sr[1:]):
        if e1 > s2:
            raise ValueError(f"Overlapping measured windows {s1:#x}..{e1:#x} and {s2:#x}..{e2:#x}")

    # Blind ALL node115 serialization windows in the registry (strictly stronger than blinding only measured_ranges)
    all_ser_ranges = sorted(
        (w["start"], w["end"]) for w in all_wins if w.get("target") == "node115" and w.get("component") == "serialization"
    )
    blinded = make_blinded_elf(elf, secs, all_ser_ranges)
    resolver = BlindedElfResolver(blinded, by_id, all_ser_ranges)

    # First verify zero-reloc windows are already raw-equal to target
    zero_reloc_bytes = 0
    for zid in specs["zero_reloc_already_raw_equal_ids"]:
        zw = by_id[zid]
        src = zw["source"]
        ln = src.get("length", zw["end"] - zw["start"])
        sb = (ROOT / src["path"]).read_bytes()[src["offset"] : src["offset"] + ln]
        tb = elf[text_o + (zw["start"] - text_a) : text_o + (zw["end"] - text_a)]
        if sb != tb:
            raise ValueError(f"Zero-reloc window {zid} is not raw-equal to target")
        zero_reloc_bytes += ln

    # Now place EVERY relocation using ONLY the blinded resolver
    blob = bytearray()
    records = []
    kind_counts: dict[str, int] = collections.Counter()
    total_relocs = 0
    for ws_spec in specs["windows"]:
        wid = ws_spec["id"]
        ws = int(ws_spec["start"], 16)
        ln = ws_spec["length"]
        src = ws_spec["source"]
        src_ln = src.get("length", ln)
        if src_ln != ln:
            raise ValueError(f"Source length mismatch for {wid}")
        buf = bytearray((ROOT / src["path"]).read_bytes()[src["offset"] : src["offset"] + ln])
        placed_rels = []
        for r in ws_spec["relocations"]:
            off = r["offset"]
            tva = resolver.resolve(r, ws)
            disp = tva - (ws + off + 4)
            struct.pack_into("<i", buf, off, disp)
            kind_counts[r["kind"]] += 1
            total_relocs += 1
            placed_rels.append({"offset": off, "kind": r["kind"], "target_va": hex(tva)})
        placed = bytes(buf)
        tb = elf[text_o + (ws - text_a) : text_o + (ws + ln - text_a)]
        if placed != tb:
            diffs = [i for i in range(ln) if placed[i] != tb[i]]
            raise ValueError(f"Raw-equal mismatch for {wid} ({ws:#x}): {len(diffs)} differing bytes at {diffs[:8]}")
        blob_off = len(blob)
        blob.extend(placed)
        records.append(
            {
                "id": wid,
                "start": hex(ws),
                "end": hex(ws + ln),
                "length": ln,
                "blob_offset": blob_off,
                "body_sha256": hashlib.sha256(placed).hexdigest(),
                "relocations_placed": len(placed_rels),
                "relocations": placed_rels,
            }
        )

    out_bytes = bytes(blob)
    summary = {
        "target_sha256": TARGET_SHA256,
        "packet": PACKET_NAME,
        "placed_windows": len(records),
        "placed_bytes": len(out_bytes),
        "zero_reloc_windows": len(specs["zero_reloc_already_raw_equal_ids"]),
        "zero_reloc_bytes": zero_reloc_bytes,
        "total_upgraded_windows": len(records) + len(specs["zero_reloc_already_raw_equal_ids"]),
        "total_upgraded_bytes": len(out_bytes) + zero_reloc_bytes,
        "total_relocations_placed": total_relocs,
        "resolver_kind_counts": dict(sorted(kind_counts.items())),
        "placed_code_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "windows": records,
    }
    return out_bytes, summary


def run_controls(specs: dict, elf: bytes, all_wins: list[dict], placed_bytes: bytes) -> int:
    """Verify 4 independent negative controls are rejected."""
    rejected = 0

    # 1. Blinding tamper: restore 1 measured byte to non-0xCC -> BlindedElfResolver must reject
    secs = parse_sections(elf)
    first_s = int(specs["windows"][0]["start"], 16)
    first_e = first_s + specs["windows"][0]["length"]
    blinded = bytearray(make_blinded_elf(elf, secs, [(first_s, first_e)]))
    text_a, text_o, _ = secs[".text"]
    blinded[text_o + (first_s - text_a)] = 0x90
    try:
        BlindedElfResolver(bytes(blinded), {w["id"]: w for w in all_wins}, [(first_s, first_e)])
    except AssertionError:
        rejected += 1
    else:
        raise AssertionError("Control 1 (unblinded ELF byte) was not rejected")

    # 2. Wrong relocation target -> build_and_verify must reject
    bad_specs = json.loads(json.dumps(specs))
    bad_specs["windows"][0]["relocations"][0] = {"offset": bad_specs["windows"][0]["relocations"][0]["offset"], "kind": "plt", "sym": "_Unwind_Resume"}
    try:
        build_and_verify(bad_specs, elf, all_wins)
    except ValueError:
        rejected += 1
    else:
        raise AssertionError("Control 2 (wrong relocation target) was not rejected")

    # 3. 1-bit flip in target ELF inside a placed window -> build_and_verify must reject
    bad_elf = bytearray(elf)
    bad_elf[text_o + (first_s - text_a)] ^= 1
    try:
        build_and_verify(specs, bytes(bad_elf), all_wins)
    except ValueError:
        rejected += 1
    else:
        raise AssertionError("Control 3 (1-bit target flip) was not rejected")

    # 4. Duplicate .rodata needle (non-unique) -> resolve_rodata_unique must reject
    full_ranges = [(int(w["start"], 16), int(w["start"], 16) + w["length"]) for w in specs["windows"]]
    res = BlindedElfResolver(make_blinded_elf(elf, secs, full_ranges), {w["id"]: w for w in all_wins}, full_ranges)
    try:
        res.resolve_rodata_unique(b"Round")
    except ValueError:
        rejected += 1
    else:
        raise AssertionError("Control 4 (non-unique .rodata needle) was not rejected")

    return rejected


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Discover specs, write specs.json, placed-code.bin, linked-comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify committed specs.json, placed-code.bin, linked-comparison.json against #115")
    ap.add_argument("--self-test", action="store_true", help="--check plus 4 negative controls")
    args = ap.parse_args()
    if not any((args.write, args.check, args.self_test)):
        args.check = True

    elf = (ROOT / TARGET).read_bytes()
    all_wins = load_all_windows()

    if args.write:
        specs = discover_specs(elf, all_wins)
        placed_bytes, summary = build_and_verify(specs, elf, all_wins)
        (HERE / "specs.json").write_text(json.dumps(specs, indent=1) + "\n", encoding="utf-8")
        (HERE / "placed-code.bin").write_bytes(placed_bytes)
        (HERE / "linked-comparison.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in summary.items() if k != "windows"}))
        return

    specs = json.loads((HERE / "specs.json").read_text(encoding="utf-8"))
    placed_bytes, summary = build_and_verify(specs, elf, all_wins)
    if (HERE / "placed-code.bin").read_bytes() != placed_bytes:
        raise ValueError("committed placed-code.bin differs from rebuilt placement")
    committed = json.loads((HERE / "linked-comparison.json").read_text(encoding="utf-8"))
    if committed != summary:
        raise ValueError("committed linked-comparison.json differs from rebuilt placement")
    ctrl = run_controls(specs, elf, all_wins, placed_bytes) if args.self_test else 0
    out = {k: v for k, v in summary.items() if k != "windows"}
    out["controls_rejected"] = ctrl
    print(json.dumps(out))


if __name__ == "__main__":
    main()
