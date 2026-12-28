#!/usr/bin/env python3
"""Independent zero-peeking relocation placement for all 56 remaining node #115 serialization windows.

Resolves all 307 x86-64 PC32 relocations across all 56 non-raw-equal serialization
windows (13,729 B total) in artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) without reading
any displacement bytes from any of the 56 target serialization windows:

  - .text targets: looked up by registered window ID in research/byte-windows.json
  - .got targets: resolved via .rela.dyn R_X86_64_GLOB_DAT symbol name (memcpy),
    unique .rela.dyn R_X86_64_RELATIVE addend matching a registered window start,
    or exact +8 sibling pairing (got_next8) verified against .rela.dyn
  - .rodata targets: matched by unique (count == 1) byte signatures in .rodata
  - .data.rel.ro targets: matched by .rela.dyn-resolved Rust trait vtables
    (drop/size/align/method), IntType 3-pointer prefix table, and bincode-fork
    core::panic::Location records (enc/write.rs:78:9, de/impls.rs:499:20,
    de/decoder.rs:93:13)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_NAME = "RE-005-node115-serialization-relocations-raw-equal"

BINCODE_LOCATIONS: dict[str, tuple[bytes, int, int, int]] = {
    "enc_write_78": (b"z_forks/bincode-fork/src/enc/write.rs", 78, 9, 6),
    "de_impls_499": (b"z_forks/bincode-fork/src/de/impls.rs", 499, 20, 2),
    "de_decoder_93": (b"z_forks/bincode-fork/src/de/decoder.rs", 93, 13, 3),
}


class ElfIndex:
    def __init__(self, elf_bytes: bytes, windows_by_id: dict[str, dict], specs: dict) -> None:
        self.elf = elf_bytes
        self.windows_by_id = windows_by_id
        self.ro_needles: dict[str, str] = specs["rodata_unique_hex"]
        self.int_type_ptr_keys: list[str] = specs["int_type_ptr_keys"]
        self.secs = self._parse_sections()
        self.rela_dyn = self._parse_rela(".rela.dyn")
        self.dyn_syms = self._parse_dynsym()
        self._cache: dict[str, int] = {}

    def _parse_sections(self) -> dict[str, tuple[int, int, int]]:
        e_shoff = struct.unpack_from("<Q", self.elf, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", self.elf, 58)
        shstr_off = struct.unpack_from("<Q", self.elf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        secs: dict[str, tuple[int, int, int]] = {}
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, _t, _f, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", self.elf, off)
            end = self.elf.index(b"\0", shstr_off + sh_name)
            name = self.elf[shstr_off + sh_name : end].decode("ascii", errors="replace")
            secs[name] = (sh_addr, sh_offset, sh_size)
        return secs

    def _parse_dynsym(self) -> list[str]:
        _a, sym_o, sym_sz = self.secs[".dynsym"]
        _sa, str_o, _str_sz = self.secs[".dynstr"]
        names: list[str] = []
        for p in range(sym_o, sym_o + sym_sz, 24):
            st_name = struct.unpack_from("<I", self.elf, p)[0]
            end = self.elf.index(b"\0", str_o + st_name)
            names.append(self.elf[str_o + st_name : end].decode("ascii", errors="replace"))
        return names

    def _parse_rela(self, sec_name: str) -> dict[int, tuple[int, int, int]]:
        _a, o, sz = self.secs[sec_name]
        out: dict[int, tuple[int, int, int]] = {}
        for p in range(o, o + sz, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.elf, p)
            out[r_off] = (r_info & 0xFFFFFFFF, r_info >> 32, r_add)
        return out

    def va_to_off(self, va: int) -> int:
        for _n, (a, o, s) in self.secs.items():
            if o and a <= va < a + s:
                return o + (va - a)
        raise KeyError(f"VA {hex(va)} not mapped to any file-backed section")

    def rodata_bytes(self) -> tuple[int, bytes]:
        a, o, s = self.secs[".rodata"]
        return a, self.elf[o : o + s]

    def resolve_rodata_unique(self, needle: bytes) -> int:
        ro_a, ro = self.rodata_bytes()
        idx = ro.find(needle)
        if idx < 0:
            raise ValueError(f"Needle not found in .rodata: {needle[:24]!r}")
        if ro.find(needle, idx + 1) >= 0:
            raise ValueError(f"Needle not unique in .rodata: {needle[:24]!r}")
        return ro_a + idx

    def resolve_got_sym(self, sym_name: str) -> int:
        got_a, _go, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, sym_idx, _add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz
            and rt == 6
            and sym_idx < len(self.dyn_syms)
            and self.dyn_syms[sym_idx] == sym_name
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got GLOB_DAT for {sym_name}, got {len(hits)}")
        return hits[0]

    def resolve_got_for_target(self, target_va: int) -> int:
        got_a, _go, got_sz = self.secs[".got"]
        hits = [
            r_off
            for r_off, (rt, _si, add) in self.rela_dyn.items()
            if got_a <= r_off < got_a + got_sz and rt == 8 and add == target_va
        ]
        if len(hits) != 1:
            raise ValueError(f"Expected unique .got RELATIVE slot for {hex(target_va)}, got {len(hits)}")
        return hits[0]

    def resolve_drr_vtable(
        self, method_va: int, size: int, align: int, has_drop: bool, occ_idx: int, expected_total: int
    ) -> int:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt != 8 or add != method_va:
                continue
            vt_va = r_off - 24
            if not (drr_a <= vt_va < drr_a + drr_sz - 32):
                continue
            vo = self.va_to_off(vt_va)
            w0, w1, w2 = struct.unpack_from("<QQQ", self.elf, vo)
            if w1 != size or w2 != align:
                continue
            if has_drop:
                if vt_va not in self.rela_dyn:
                    continue
            else:
                if w0 != 0 or vt_va in self.rela_dyn:
                    continue
            hits.append(vt_va)
        hits.sort()
        if len(hits) != expected_total:
            raise ValueError(f"Expected {expected_total} vtables for {hex(method_va)}, got {len(hits)}")
        return hits[occ_idx]

    def resolve_drr_locations(self, file_bytes: bytes, line: int, col: int, expected_count: int) -> list[int]:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        ro_a, ro = self.rodata_bytes()
        str_vas: set[int] = set()
        pos = 0
        while True:
            idx = ro.find(file_bytes, pos)
            if idx < 0:
                break
            str_vas.add(ro_a + idx)
            pos = idx + 1
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt == 8 and add in str_vas and drr_a <= r_off <= drr_a + drr_sz - 24:
                lo = self.va_to_off(r_off)
                slen, lc = struct.unpack_from("<QQ", self.elf, lo + 8)
                if slen == len(file_bytes) and lc == ((col << 32) | line):
                    hits.append(r_off)
        hits.sort()
        if len(hits) != expected_count:
            raise ValueError(f"Expected {expected_count} Locations for {file_bytes!r}:{line}:{col}, got {len(hits)}")
        return hits

    def resolve_drr_ptr_table(self, target_vas: list[int]) -> int:
        drr_a, _o, drr_sz = self.secs[".data.rel.ro"]
        hits: list[int] = []
        for r_off, (rt, _si, add) in self.rela_dyn.items():
            if rt == 8 and add == target_vas[0] and drr_a <= r_off <= drr_a + drr_sz - 8 * len(target_vas):
                if all(
                    (r_off + 8 * i) in self.rela_dyn
                    and self.rela_dyn[r_off + 8 * i][0] == 8
                    and self.rela_dyn[r_off + 8 * i][2] == target_vas[i]
                    for i in range(len(target_vas))
                ):
                    hits.append(r_off)
        if len(hits) != 1:
            raise ValueError(f"Expected unique pointer table in .data.rel.ro, got {len(hits)}")
        return hits[0]

    def resolve_key(self, key: str) -> int:
        if key in self._cache:
            return self._cache[key]

        if key.startswith("reg:"):
            val = int(self.windows_by_id[key[4:]]["start"])
        elif key.startswith("got_sym:"):
            val = self.resolve_got_sym(key[8:])
        elif key.startswith("got_reg:"):
            val = self.resolve_got_for_target(int(self.windows_by_id[key[8:]]["start"]))
        elif key.startswith("got_next8:"):
            _prefix, prev_wid, target_wid = key.split(":", 2)
            prev_got = self.resolve_got_for_target(int(self.windows_by_id[prev_wid]["start"]))
            val = prev_got + 8
            rt, _si, add = self.rela_dyn[val]
            expected_va = int(self.windows_by_id[target_wid]["start"])
            if rt != 8 or add != expected_va:
                raise ValueError(f"GOT slot {hex(val)} addend {hex(add)} != {hex(expected_va)}")
        elif key.startswith("ro:"):
            val = self.resolve_rodata_unique(bytes.fromhex(self.ro_needles[key]))
        elif key == "drr:int_type_ptr_table":
            vas = [self.resolve_key(k) for k in self.int_type_ptr_keys]
            val = self.resolve_drr_ptr_table(vas)
        elif key.startswith("drr:loc:"):
            _drr, _loc, loc_name, idx_s = key.split(":")
            fbytes, line, col, total = BINCODE_LOCATIONS[loc_name]
            val = self.resolve_drr_locations(fbytes, line, col, total)[int(idx_s)]
        elif key.startswith("drr:vtable:"):
            _drr, _vt, mid, sz_s, al_s, drop_s, idx_s, tot_s = key.split(":")
            val = self.resolve_drr_vtable(
                int(self.windows_by_id[mid]["start"]),
                int(sz_s),
                int(al_s),
                bool(int(drop_s)),
                int(idx_s),
                int(tot_s),
            )
        else:
            raise KeyError(f"Unknown target key: {key}")

        self._cache[key] = val
        return val


def load_pinned_source(repo_root: Path, prior_src: dict, length: int, wid: str) -> bytes:
    p = repo_root / prior_src["path"]
    off = int(prior_src.get("offset", 0))
    enc = prior_src["encoding"]
    if enc == "binary":
        data = p.read_bytes()[off : off + length]
    elif enc == "hex":
        raw = bytes.fromhex(p.read_text(encoding="utf-8").strip())
        data = raw[off : off + length]
    else:
        raise ValueError(f"Unsupported encoding {enc}")
    if len(data) != length:
        raise ValueError(f"Source length mismatch for {wid}: {len(data)} != {length}")
    if hashlib.sha256(data).hexdigest() != prior_src["body_sha256"]:
        raise ValueError(f"Pinned source sha256 mismatch for {wid}")
    return data


def build_packet(repo_root: Path, packet_dir: Path) -> tuple[bytes, dict]:
    target_path = repo_root / "artifacts/node/115/hl-node"
    elf_bytes = target_path.read_bytes()
    actual_sha = hashlib.sha256(elf_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    tools_dir = str(repo_root / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import byte_progress

    bw = byte_progress.load_registry(repo_root)
    windows_by_id = {w["id"]: w for w in bw["windows"]}
    specs = json.loads((packet_dir / "specs.json").read_text(encoding="utf-8"))

    idx = ElfIndex(elf_bytes, windows_by_id, specs)

    placed_chunks: list[bytes] = []
    records: list[dict] = []
    placed_offset = 0
    total_prior_raw = 0
    total_placed_raw = 0
    total_bytes = 0
    total_relocs = 0

    neg_shift_8_rejected = 0
    neg_bitflip_rejected = 0
    neg_reversal_ok = 0

    for wspec in specs["windows"]:
        wid = wspec["id"]
        w = windows_by_id[wid]
        start = int(w["start"])
        end = int(w["end"])
        length = end - start
        src_bytes = load_pinned_source(repo_root, wspec["prior_source"], length, wid)

        buf = bytearray(src_bytes)
        placed_relocs: list[dict] = []
        for rspec in wspec["relocations"]:
            off = int(rspec["offset"])
            addend = int(rspec["addend"])
            tkey = rspec["target_key"]
            target_va = idx.resolve_key(tkey)
            disp = target_va + addend - (start + off)
            struct.pack_into("<i", buf, off, disp)
            placed_relocs.append(
                {
                    "offset": off,
                    "addend": addend,
                    "target_key": tkey,
                    "resolved_va": hex(target_va),
                }
            )
        placed_bytes = bytes(buf)

        t_off = idx.va_to_off(start)
        target_bytes = elf_bytes[t_off : t_off + length]
        if hashlib.sha256(target_bytes).hexdigest() != w["target_body_sha256"]:
            raise RuntimeError(f"Target body digest mismatch for {wid}")

        prior_raw = sum(1 for a, b in zip(src_bytes, target_bytes) if a == b)
        placed_raw = sum(1 for a, b in zip(placed_bytes, target_bytes) if a == b)
        raw_equal = placed_bytes == target_bytes
        if not raw_equal:
            diffs = [i for i, (a, b) in enumerate(zip(placed_bytes, target_bytes)) if a != b]
            raise RuntimeError(f"Window {wid} not 100% raw-equal: {len(diffs)} diffs at {diffs[:16]}")

        # Negative controls:
        for rspec in wspec["relocations"]:
            off = int(rspec["offset"])
            addend = int(rspec["addend"])
            target_va = idx.resolve_key(rspec["target_key"])
            mut = bytearray(placed_bytes)
            struct.pack_into("<i", mut, off, (target_va + 8) + addend - (start + off))
            if bytes(mut) != target_bytes:
                neg_shift_8_rejected += 1

        mut_bit = bytearray(placed_bytes)
        mut_bit[0] ^= 0x01
        if bytes(mut_bit) != target_bytes:
            neg_bitflip_rejected += 1

        rev = bytearray(placed_bytes)
        for rspec in wspec["relocations"]:
            off = int(rspec["offset"])
            rev[off : off + 4] = src_bytes[off : off + 4]
        if hashlib.sha256(bytes(rev)).hexdigest() == wspec["prior_source"]["body_sha256"]:
            neg_reversal_ok += 1

        records.append(
            {
                "id": wid,
                "label": wspec["label"],
                "start": hex(start),
                "end": hex(end),
                "length": length,
                "placed_offset": placed_offset,
                "prior_raw_equal_bytes": prior_raw,
                "placed_raw_equal_bytes": placed_raw,
                "gain_bytes": placed_raw - prior_raw,
                "target_body_sha256": w["target_body_sha256"],
                "placed_body_sha256": hashlib.sha256(placed_bytes).hexdigest(),
                "raw_equal": raw_equal,
                "relocations_placed": placed_relocs,
            }
        )
        placed_chunks.append(placed_bytes)
        placed_offset += length
        total_prior_raw += prior_raw
        total_placed_raw += placed_raw
        total_bytes += length
        total_relocs += len(wspec["relocations"])

    placed_bin = b"".join(placed_chunks)
    comparison = {
        "packet": PACKET_NAME,
        "component": "serialization",
        "target": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "windows_total": len(records),
        "windows_raw_equal": sum(1 for r in records if r["raw_equal"]),
        "bytes_total": total_bytes,
        "prior_raw_equal_bytes": total_prior_raw,
        "placed_raw_equal_bytes": total_placed_raw,
        "raw_equal_gain_bytes": total_placed_raw - total_prior_raw,
        "relocations_placed_total": total_relocs,
        "placed_bin_sha256": hashlib.sha256(placed_bin).hexdigest(),
        "negative_controls": {
            "reloc_shift_plus_8_rejected": neg_shift_8_rejected,
            "reloc_shift_plus_8_total": total_relocs,
            "body_bitflip_rejected": neg_bitflip_rejected,
            "body_bitflip_total": len(records),
            "reversal_to_prior_source_ok": neg_reversal_ok,
            "reversal_to_prior_source_total": len(records),
        },
        "records": records,
    }
    return placed_bin, comparison


def write_manifest(packet_dir: Path) -> None:
    files = sorted(
        p.name
        for p in packet_dir.iterdir()
        if p.is_file() and p.name != "MANIFEST.sha256" and not p.name.startswith(".")
    )
    lines = [f"{hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()}  {name}\n" for name in files]
    (packet_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write placed.bin, comparison.json, and MANIFEST.sha256")
    parser.add_argument("--verify", action="store_true", help="Verify committed outputs match fresh zero-peeking build")
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    placed_bin, comparison = build_packet(repo_root, packet_dir)
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

    nc = comparison["negative_controls"]
    assert nc["reloc_shift_plus_8_rejected"] == nc["reloc_shift_plus_8_total"]
    assert nc["body_bitflip_rejected"] == nc["body_bitflip_total"]
    assert nc["reversal_to_prior_source_ok"] == nc["reversal_to_prior_source_total"]

    if args.write:
        (packet_dir / "placed.bin").write_bytes(placed_bin)
        (packet_dir / "comparison.json").write_bytes(comp_bytes)
        write_manifest(packet_dir)

    if args.verify or not args.write:
        if (packet_dir / "placed.bin").read_bytes() != placed_bin:
            print("FAIL: placed.bin differs from fresh rebuild", file=sys.stderr)
            return 1
        if (packet_dir / "comparison.json").read_bytes() != comp_bytes:
            print("FAIL: comparison.json differs from fresh rebuild", file=sys.stderr)
            return 1

    print(
        f"OK {PACKET_NAME}: {comparison['windows_raw_equal']}/{comparison['windows_total']} windows "
        f"100% raw-equal ({comparison['placed_raw_equal_bytes']}/{comparison['bytes_total']} B, "
        f"+{comparison['raw_equal_gain_bytes']} B, {comparison['relocations_placed_total']} relocs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
