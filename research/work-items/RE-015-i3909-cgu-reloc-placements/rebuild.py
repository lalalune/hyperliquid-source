#!/usr/bin/env python3
"""RE-015 (Issue #3909): Independent relocation placement for node #115 global_constants CGU + Chain::fmt.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Derives every placement strictly from compiled rustc +1.95.0 object sections,
symbols, and relocations together with authenticated ELF metadata (.rela.dyn,
.rela.plt, .dynsym, .rodata, .data.rel.ro) and outside .text FDEs BEFORE
comparing against the 38 measured windows' target displacements.
Vendor serde_json Location records (whose paths differ from crates.io) are NOT
rewritten and stay honestly masked as residual relocations.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

EXT_BINDINGS_REL = "research/work-items/RE-002-node115-thinlto-external-slots-link/bindings.json"
EXT_BINDINGS_SHA256 = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"
STD_CENSUS_REL = "research/work-items/RE-002-node115-thinlto-std-vendor-census/census.json"

AWS_NAMES = [
    b"Ec", b"DummyTokyo", b"DummyTokyo2", b"GaOnchain", b"GbOnchain",
    b"NodeTestnet", b"NodeTestnet2", b"NodeTestnet3", b"NodeTestnet4",
    b"Ea", b"Ea2", b"Ea3", b"EaMm", b"EaTx",
    b"HeavyTestnet", b"HeavyMainnet", b"Eb", b"Ed", b"Ee",
    b"SoloTestnet", b"SoloMainnet", b"LockerTestnet", b"LockerMainnet",
    b"RpcTestnet", b"RpcSandbox", b"RpcMainnet", b"RpcMainnet2",
    b"Sa", b"Sb", b"Sc", b"Sd", b"WebSandbox", b"SoloSandbox",
    b"NvTestnet", b"NvTestnet2", b"NvMainnet", b"NvMainnet2", b"NvMainnet3",
    b"JoinMainnet", b"DummyNv",
    b"FBinSpot", b"FBinSpot2", b"FBinSpot3", b"FBinSpot4",
    b"FBinSpot5", b"FBinSpot6", b"FBinSpot7", b"FBinSpot8",
    b"FBinPerp", b"FBinPerp2",
    b"FOkexSpot", b"FOkexSpot2", b"FOkexPerp",
    b"FHuobiSpot", b"FHuobiSpot2", b"FHuobiSpot3", b"FHuobiSpot4",
    b"FHuobiPi", b"FHuobiPerp",
    b"FCobSpot", b"FKraSpot", b"FBybitSpot",
    b"ScratchDummy", b"ScratchCron", b"OBinSpot", b"FHlPerp",
    b"GaHlPerp", b"GaHlPerp2", b"GaHlPerp3",
    b"GbHlPerp", b"GbHlPerp2", b"GbHlPerp3",
    b"GcHlPerp", b"GcHlPerp2",
    b"GdHlPerp", b"GdHlPerp2",
    b"GsHlPerp", b"EaHlPerp", b"EbHlPerp",
]

CGU_LO = 0x1772F80
CGU_HI = 0x1778AD7
CHAIN_FMT_VA = 0x1778C60
ALREADY_RAW_EQUAL_VA = 0x1778770


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise AssertionError(msg)


class NodeImage:
    """Authenticated static view of node #115 ELF sections, FDEs, and dynamic relocations."""

    def __init__(self) -> None:
        raw = (ROOT / TARGET_REL).read_bytes()
        require(len(raw) == TARGET_SIZE and digest(raw) == TARGET_SHA256, "target node #115 digest mismatch")
        self.raw = raw
        self.secs = {s["name"]: s for s in sections(raw)}
        text = self.secs[".text"]
        self.text_va = text["address"]
        self.text_shift = text["offset"] - text["address"]
        self.ro = raw[self.secs[".rodata"]["offset"] : self.secs[".rodata"]["offset"] + self.secs[".rodata"]["size"]]
        self.ro_va = self.secs[".rodata"]["address"]
        self.relro = raw[
            self.secs[".data.rel.ro"]["offset"] : self.secs[".data.rel.ro"]["offset"] + self.secs[".data.rel.ro"]["size"]
        ]
        self.relro_va = self.secs[".data.rel.ro"]["address"]
        self.got_va = self.secs[".got"]["address"]
        self.got_end = self.got_va + self.secs[".got"]["size"]

        # Exact .text FDE table directly from authenticated .eh_frame
        self.frames: dict[int, int] = {}
        self.fde_by_size: dict[int, list[int]] = defaultdict(list)
        for frame in fde_extents(raw)[1]:
            if frame["section"] == ".text":
                a, b = frame["start"], frame["end"]
                self.frames[a] = b
                self.fde_by_size[b - a].append(a)

        # Dynamic symbol names
        dynsym = self.secs[".dynsym"]
        dynstr = self.secs[".dynstr"]

        def dynstr_at(off: int) -> str:
            end = raw.find(b"\x00", dynstr["offset"] + off)
            return raw[dynstr["offset"] + off : end].decode("utf-8", "replace")

        def dynsym_name(idx: int) -> str:
            st_name = struct.unpack_from("<I", raw, dynsym["offset"] + idx * 24)[0]
            return dynstr_at(st_name)

        # .rela.dyn
        rela_dyn = self.secs[".rela.dyn"]
        self.got_by_target: dict[int, list[int]] = defaultdict(list)
        self.got_by_sym: dict[str, int] = {}
        self.got_target: dict[int, int] = {}
        self.relro_relocs: dict[int, int] = {}
        self.relro_descriptors: dict[bytes, list[tuple[int, int]]] = defaultdict(list)
        for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
            rt = r_info & 0xFFFFFFFF
            rsym = r_info >> 32
            if self.got_va <= r_off < self.got_end:
                if rt == 8:
                    self.got_by_target[r_add].append(r_off)
                    self.got_target[r_off] = r_add
                elif rt == 6 and rsym:
                    self.got_by_sym[dynsym_name(rsym)] = r_off
            if rt == 8 and self.relro_va <= r_off < self.relro_va + len(self.relro):
                self.relro_relocs[r_off] = r_add
                if r_off <= self.relro_va + len(self.relro) - 24 and self.ro_va <= r_add < self.ro_va + len(self.ro):
                    suffix = self.relro[r_off - self.relro_va + 8 : r_off - self.relro_va + 24]
                    self.relro_descriptors[suffix].append((r_off, r_add))

        # .rela.plt -> PLT entry VAs
        rela_plt = self.secs[".rela.plt"]
        plt_va = self.secs[".plt"]["address"]
        self.plt_by_sym: dict[str, int] = {}
        for idx, off in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24)):
            _r_off, r_info, _r_add = struct.unpack_from("<QQq", raw, off)
            self.plt_by_sym[dynsym_name(r_info >> 32)] = plt_va + 16 * (idx + 1)

    def text_slice(self, start: int, end: int) -> bytes:
        require(self.frames.get(start) == end, f"FDE extent mismatch for {hex(start)}..{hex(end)}")
        return self.raw[start + self.text_shift : end + self.text_shift]

    def match_fde_candidates(self, obj, sh: int, exclude: set[int]) -> list[int]:
        raw = obj.section(sh)
        n = len(raw)
        rels = obj.rel.get(sh, [])
        spans, last = [], 0
        for at, k, _, _ in rels:
            if k not in (2, 4, 9) or at < last or raw[at : at + 4] != b"\x00\x00\x00\x00":
                return []
            if at > last:
                spans.append((last, raw[last:at]))
            last = at + 4
        if last < n:
            spans.append((last, raw[last:]))
        spans.sort(key=lambda pair: -len(pair[1]))
        if not spans:
            return []
        hits = []
        for a in self.fde_by_size.get(n, []):
            if a in exclude:
                continue
            if all(self.raw[a + self.text_shift + o : a + self.text_shift + o + len(b)] == b for o, b in spans):
                hits.append(a)
        return hits

    def find_ro_all(self, payload: bytes, align: int = 1, lo: int | None = None, hi: int | None = None) -> list[int]:
        start_off = 0 if lo is None else max(0, lo - self.ro_va)
        end_off = len(self.ro) if hi is None else min(len(self.ro), hi - self.ro_va)
        hits = []
        pos = start_off
        while True:
            idx = self.ro.find(payload, pos, end_off)
            if idx == -1:
                break
            va = self.ro_va + idx
            if va % align == 0:
                hits.append(va)
            pos = idx + 1
        return hits

    def find_location(self, path_str: str, line: int, col: int) -> list[int]:
        pb = path_str.encode("utf-8")
        suffix = struct.pack("<QII", len(pb), line, col)
        return [
            site
            for site, ptr in self.relro_descriptors.get(suffix, [])
            if self.ro[ptr - self.ro_va : ptr - self.ro_va + len(pb)] == pb
        ]

    def find_vtable(self, drop_va: int | None, size: int, align: int, method_va: int | None) -> list[int]:
        hits = []
        for off in range(0, len(self.relro) - 32 + 1, 8):
            va = self.relro_va + off
            if self.relro_relocs.get(va) != drop_va:
                continue
            if method_va is not None and self.relro_relocs.get(va + 24) != method_va:
                continue
            sz, al = struct.unpack_from("<QQ", self.relro, off + 8)
            if (sz, al) == (size, align):
                hits.append(va)
        return hits


def load_obj_parser():
    mod = runpy.run_path(str(PACKETS / "RE-002-node115-sysroot-imports-link/rebuild.py"))
    return mod["V"]["Obj"]


def find_latest_prefix(deps: Path) -> str:
    app_objs = sorted(deps.glob("app-*.global_constants-*.o"), key=lambda p: p.stat().st_mtime, reverse=True)
    require(bool(app_objs), f"No ThinLTO global_constants .o files in {deps}")
    return app_objs[0].name.split(".")[0]


def load_objects(deps: Path, chain_fmt_obj: Path) -> tuple[dict, str, list[dict]]:
    Obj = load_obj_parser()
    prefix = find_latest_prefix(deps)
    want = ("global_constants", ".std-", ".core-", ".alloc-", ".serde_core-", ".serde_json-", ".app.")
    objs = {}
    obj_hashes = []
    for p in sorted(deps.glob(f"{prefix}.*.o")):
        if any(k in p.name for k in want):
            data = p.read_bytes()
            objs[p.name] = Obj("thin", p.name, data)
            obj_hashes.append({"name": p.name, "sha256": digest(data), "bytes": len(data)})
    cf_data = chain_fmt_obj.read_bytes()
    objs["chain_fmt.o"] = Obj("rlib", "chain_fmt.o", cf_data)
    obj_hashes.append({"name": "chain_fmt.o", "sha256": digest(cf_data), "bytes": len(cf_data)})
    return objs, prefix, obj_hashes


def decode_cgu_residual_pair(img: NodeImage, matched_cgu_vas: set[int]) -> dict[str, int]:
    """Identify the only two unmatched FDEs inside [CGU_LO, CGU_HI) solely from their own bodies."""
    cgu_fdes = sorted(a for a in img.frames if CGU_LO <= a < CGU_HI)
    residual = [a for a in cgu_fdes if a not in matched_cgu_vas]
    require(len(residual) == 2, f"Expected exactly 2 unmatched CGU FDEs, found {[hex(x) for x in residual]}")
    peek_error_va = None
    error_va = None
    for a in residual:
        body = img.text_slice(a, img.frames[a])
        # peek_error contains `cmp rdx, -1` (48 83 fa ff) + `inc rdx` (48 ff c2) + `cmovae rdx, rsi` (48 0f 43 d6)
        if b"\x48\x83\xfa\xff" in body and b"\x48\xff\xc2" in body and b"\x48\x0f\x43\xd6" in body:
            require(peek_error_va is None, "ambiguous peek_error")
            peek_error_va = a
        elif b"\x48\x83\xfa\xff" not in body and b"\x48\x8b\x57\x28" in body:
            require(error_va is None, "ambiguous error")
            error_va = a
    require(peek_error_va is not None and error_va is not None, "could not distinguish peek_error vs error")
    return {"peek_error": peek_error_va, "error": error_va}


def disambiguate_invalid_value_slot(img: NodeImage, candidate_slots: list[int], want_substr: bytes) -> int:
    """Disambiguate serde_json::Error::invalid_value vs invalid_type solely from callee's own .rodata ref."""
    matched = []
    for sl in candidate_slots:
        fva = img.got_target[sl]
        body = img.text_slice(fva, img.frames[fva])
        # Scan RIP-relative LEA instructions (48 8d xx disp32) inside callee body
        found_str = False
        for i in range(len(body) - 7):
            if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", body, i + 3)[0]
                dst = fva + i + 7 + disp
                if img.ro_va <= dst < img.ro_va + len(img.ro) - 32:
                    if want_substr in img.ro[dst - img.ro_va : dst - img.ro_va + 32]:
                        found_str = True
                        break
        if found_str:
            matched.append(sl)
    require(len(matched) == 1, f"expected 1 slot matching {want_substr!r}, got {[hex(x) for x in matched]}")
    return matched[0]


def build_plan_and_link(
    img: NodeImage,
    objs: dict,
    registry_path: Path,
) -> tuple[dict, dict, bytes, list[dict]]:
    """Construct complete non-circular placement plan BEFORE checking target displacements, then verify."""
    reg = json.loads(registry_path.read_text(encoding="utf-8"))
    cgu_windows = sorted(
        [w for w in reg["windows"] if w.get("component") == "constants" and CGU_LO <= w["start"] <= CHAIN_FMT_VA],
        key=lambda x: x["start"],
    )
    require(len(cgu_windows) == 39, f"expected 39 CGU+Chain::fmt windows, got {len(cgu_windows)}")
    measured_all = {w["start"] for w in cgu_windows}

    # Index all defined FUNC/OBJECT symbols across loaded objects
    def_by_sym: dict[str, tuple[str, int, dict]] = {}
    for oname, obj in objs.items():
        for s in obj.syms:
            if s["shndx"] and s["name"] and s["type"] in (1, 2):
                def_by_sym[s["name"]] = (oname, s["shndx"], s)

    # Step 1: Match all 39 CGU + Chain::fmt windows to their compiled object sections (outside relocations)
    win_objs: dict[int, tuple[str, int, str, bytes, list]] = {}
    cgu_sym_to_vas: dict[str, list[int]] = defaultdict(list)
    for w in cgu_windows:
        s, e = w["start"], w["end"]
        t_bytes = img.text_slice(s, e)
        require(digest(t_bytes) == w["target_body_sha256"], f"target sha256 mismatch for {w['id']}")
        found = None
        for oname, obj in objs.items():
            if "global_constants" not in oname and oname != "chain_fmt.o" and ".app." not in oname:
                continue
            for sh, fsym in obj.func_of.items():
                raw = obj.section(sh)
                if len(raw) != len(t_bytes):
                    continue
                rels = obj.rel.get(sh, [])
                rel_dicts = [{"offset": a, "kind": k, "width": 4, "addend": d} for a, k, _, d in rels]
                res = compare(raw, t_bytes, rel_dicts)
                if res["relocation_qualified"] and not res["non_relocation_difference_offsets"]:
                    sname = obj.syms[fsym]["name"] if isinstance(fsym, int) else fsym
                    found = (oname, sh, sname, raw, rels)
                    break
            if found:
                break
        require(found is not None, f"failed to reproduce {w['id']} ({hex(s)}..{hex(e)})")
        win_objs[s] = found
        cgu_sym_to_vas[found[2]].append(s)

    # Step 2: Independent anchor discovery (NO caller displacements read anywhere in Steps 2-6!)
    # 2a. External allocator + overflow panic bindings from pinned RE-002-node115-thinlto-external-slots-link
    ext_raw = (ROOT / EXT_BINDINGS_REL).read_bytes()
    require(digest(ext_raw) == EXT_BINDINGS_SHA256, "external-slots bindings.json digest mismatch")
    ext_doc = json.loads(ext_raw)
    ext_slot_by_sym: dict[tuple[int, str], int] = {}
    for row in ext_doc["bindings"]:
        ext_slot_by_sym[(row[0], row[1])] = row[2]
    for peer in ext_doc["peers"]:
        ext_slot_by_sym[(9, peer["name"])] = peer["slot"]
    # Verify every used external slot is a real .rela.dyn GOT entry
    for sym_name in (
        "_rjem_malloc",
        "_rjem_sdallocx",
        "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow",
        "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_sub_overflow",
        "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_mul_overflow",
    ):
        require((9, sym_name) in ext_slot_by_sym and ext_slot_by_sym[(9, sym_name)] in img.got_target, f"missing {sym_name}")

    # 2b. Pinned std::fs::read_to_string::inner from RE-002-node115-thinlto-std-vendor-census
    std_doc = json.loads((ROOT / STD_CENSUS_REL).read_text(encoding="utf-8"))
    rts_rows = [
        r for r in std_doc["records"]
        if r.get("symbol") == "_RNvNvNtCsjrHSEGnQ3l9_3std2fs14read_to_string5inner"
    ]
    require(len(rts_rows) == 1, "expected unique read_to_string::inner in std census")
    rts_va = rts_rows[0]["start"]
    require(rts_va not in measured_all and len(img.got_by_target[rts_va]) == 1, "read_to_string::inner GOT")
    rts_got = img.got_by_target[rts_va][0]

    # 2c. Residual 2 CGU FDEs (peek_error vs error) identified strictly from their own bodies
    cgu_matched_only = {va for va in measured_all if CGU_LO <= va < CGU_HI}
    residual_pair = decode_cgu_residual_pair(img, cgu_matched_only)

    # 2d. Globally unique 4 first-party global_constants Locations -> anchors CGU .data.rel.ro span
    loc_aws_1 = img.find_location("global_constants/src/aws_name.rs", 295, 44)
    loc_aws_2 = img.find_location("global_constants/src/aws_name.rs", 295, 68)
    loc_sc_1 = img.find_location("global_constants/src/static_config.rs", 61, 17)
    loc_sc_2 = img.find_location("global_constants/src/static_config.rs", 24, 9)
    require(
        len(loc_aws_1) == len(loc_aws_2) == len(loc_sc_1) == len(loc_sc_2) == 1,
        "4 first-party global_constants Locations must be globally unique",
    )
    cgu_relro_lo = min(loc_aws_1[0], loc_aws_2[0], loc_sc_1[0], loc_sc_2[0])
    cgu_relro_hi = max(loc_aws_1[0], loc_aws_2[0], loc_sc_1[0], loc_sc_2[0]) + 24

    # 2e. 79-entry AwsName (&str) array in .data.rel.ro -> nearest to cgu_relro_lo
    aws_tables = []
    for site, ptr in sorted(img.relro_relocs.items()):
        if site + 79 * 16 > img.relro_va + len(img.relro):
            continue
        if not (img.ro_va <= ptr < img.ro_va + len(img.ro)):
            continue
        if img.ro[ptr - img.ro_va : ptr - img.ro_va + 2] != b"Ec":
            continue
        if struct.unpack_from("<Q", img.relro, site - img.relro_va + 8)[0] != 2:
            continue
        ptrs = {}
        ok = True
        for i, nm in enumerate(AWS_NAMES):
            p_i = img.relro_relocs.get(site + i * 16)
            l_i = struct.unpack_from("<Q", img.relro, site + i * 16 - img.relro_va + 8)[0]
            if p_i is None or l_i != len(nm) or img.ro[p_i - img.ro_va : p_i - img.ro_va + l_i] != nm:
                ok = False
                break
            ptrs[nm] = p_i
        if ok:
            aws_tables.append((site, ptrs))
    require(len(aws_tables) == 2, f"expected 2 AwsName 79-entry tables, found {len(aws_tables)}")
    aws_tables.sort(key=lambda t: abs(t[0] - cgu_relro_lo))
    cgu_aws_table_va, cgu_aws_str_ptrs = aws_tables[0]
    other_aws_table_va, other_aws_str_ptrs = aws_tables[1]

    # Anchored mergeable .rodata.cst8 and .rodata.cst4 pool bounds from the 8B/4B AwsName entries
    cst8_ptrs = [p for nm, p in cgu_aws_str_ptrs.items() if len(nm) == 8]
    cst4_ptrs = [p for nm, p in cgu_aws_str_ptrs.items() if len(nm) == 4]
    cst8_lo, cst8_hi = min(cst8_ptrs), max(cst8_ptrs) + 8
    # Expand cst4 slightly around its 2 AwsName anchors within 4-byte merged section
    cst4_lo, cst4_hi = min(cst4_ptrs) - 0x400, max(cst4_ptrs) + 0x200

    # 2f. All 7 jump tables uniquely matched across all of .rodata
    jt_va_by_key: dict[tuple[str, int], int] = {}
    jt_records = []
    for va, (oname, sh, _, _, rels) in sorted(win_objs.items()):
        obj = objs[oname]
        uses = defaultdict(list)
        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            key = sym["shndx"]
            if k == 2 and key and not sym["value"] and obj.secname[key].startswith(".rodata") and obj.rel.get(key):
                uses[key].append((at, add))
        for key, refs in uses.items():
            raw_jt, cells = obj.section(key), obj.rel[key]
            require(len(raw_jt) == 4 * len(cells) and raw_jt == bytes(len(raw_jt)), "invalid jump table")
            addends = [add for _, _, _, add in cells]
            d01 = (addends[1] - 4) - addends[0]
            choices = []
            for off in range(0, len(img.ro) - len(raw_jt) + 1, 4):
                c0, c1 = struct.unpack_from("<ii", img.ro, off)
                if c1 - c0 != d01:
                    continue
                tva = img.ro_va + off
                if c0 != (va + addends[0]) - tva:
                    continue
                if all(
                    struct.unpack_from("<i", img.ro, off + 4 * i)[0] == (va + add) - (tva + 4 * i)
                    for i, add in enumerate(addends)
                ):
                    choices.append(tva)
            require(len(choices) == 1, f"jump table for {hex(va)} not unique: {[hex(c) for c in choices]}")
            tva = choices[0]
            jt_va_by_key[(oname, key)] = tva
            jt_records.append({"owner_va": hex(va), "table_va": hex(tva), "entries": len(addends)})
    require(len(jt_va_by_key) == 7, f"expected 7 unique jump tables, found {len(jt_va_by_key)}")
    chain_jt_va = next(tva for (oname, _), tva in jt_va_by_key.items() if oname == "chain_fmt.o")
    cgu_jts = [tva for (oname, _), tva in jt_va_by_key.items() if oname != "chain_fmt.o"]
    cgu_ro_lo = min(cgu_jts)
    cgu_ro_hi = chain_jt_va  # strictly before Chain::fmt table
    chain_ro_lo = chain_jt_va
    chain_ro_hi = chain_jt_va + 0x60  # covers Chain::fmt table + struct StaticConfig + Local..Mainnet

    # 2g. Anchor z_vendor/serde_json crate .text span via globally unique ParserNumber::invalid_type + SliceRead::parse_str
    sj_anchor_vas = []
    for sname, (doname, dsh, dsym) in def_by_sym.items():
        if "ParserNumber12invalid_type" in sname or ("SliceRead" in sname and "10ignore_str" in sname):
            cands = img.match_fde_candidates(objs[doname], dsh, exclude=measured_all)
            if len(cands) == 1:
                sj_anchor_vas.append(cands[0])
    require(len(sj_anchor_vas) == 2, f"expected 2 unique serde_json crate anchors, got {[hex(x) for x in sj_anchor_vas]}")
    sj_crate_lo, sj_crate_hi = min(sj_anchor_vas), max(sj_anchor_vas) + 0x1000

    # Step 3: Resolve external symbol table (kind, sym_name) -> (dest_va, basis)
    ext_keys = set()
    for va, (oname, sh, _, _, rels) in win_objs.items():
        obj = objs[oname]
        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            if sym["shndx"] == 0 and sym["name"]:
                ext_keys.add((k, sym["name"]))

    ext_plan: dict[tuple[int, str], tuple[int, str]] = {}
    ext_multi_func: dict[tuple[int, str], tuple[list[int], str]] = {}
    for k, name in sorted(ext_keys):
        if k == 4 and name in img.plt_by_sym:
            ext_plan[(k, name)] = (img.plt_by_sym[name], "plt_dynsym")
            continue
        if k == 9 and name in img.got_by_sym:
            ext_plan[(k, name)] = (img.got_by_sym[name], "got_dynsym")
            continue
        if (k, name) in ext_slot_by_sym:
            ext_plan[(k, name)] = (ext_slot_by_sym[(k, name)], "pinned_external_slot")
            continue
        if k == 9 and name == "_RNvNvNtCsjrHSEGnQ3l9_3std2fs14read_to_string5inner":
            ext_plan[(k, name)] = (rts_got, "pinned_std_census_got")
            continue
        if k == 4 and "10peek_error17h" in name and "serde_json2de" in name:
            ext_plan[(k, name)] = (residual_pair["peek_error"], "cgu_residual_pair_body")
            continue
        if k == 4 and "5error17h" in name and "serde_json2de21Deserializer" in name:
            ext_plan[(k, name)] = (residual_pair["error"], "cgu_residual_pair_body")
            continue
        if name in def_by_sym:
            doname, dsh, dsym = def_by_sym[name]
            dobj = objs[doname]
            if dsym["type"] == 2:
                # Intra-CGU matched function
                if name in cgu_sym_to_vas:
                    vas = cgu_sym_to_vas[name]
                    if len(vas) == 1:
                        fva = vas[0]
                        if k == 9 and len(img.got_by_target[fva]) == 1:
                            ext_plan[(k, name)] = (img.got_by_target[fva][0], "cgu_export_got")
                            continue
                        if k in (2, 4):
                            ext_plan[(k, name)] = (fva, "cgu_func")
                            continue
                    elif k in (2, 4):
                        ext_multi_func[(k, name)] = (vas, "cgu_func_nearest")
                        continue
                # First check if this compiled function matches a CGU FDE inside measured_all (e.g. fix_position 0x1778060)!
                if k in (2, 4):
                    cgu_cands = img.match_fde_candidates(dobj, dsh, exclude=set())
                    cgu_in = [c for c in cgu_cands if CGU_LO <= c < CGU_HI]
                    if len(cgu_in) == 1:
                        ext_plan[(k, name)] = (cgu_in[0], "cgu_func")
                        continue
                    elif len(cgu_in) > 1:
                        ext_multi_func[(k, name)] = (cgu_in, "cgu_func_nearest")
                        continue
                # External function matched across all node #115 FDEs
                cands = img.match_fde_candidates(dobj, dsh, exclude=measured_all)
                if k == 9:
                    slots = [sl for c in cands for sl in img.got_by_target.get(c, [])]
                    # Special check: serde_json::Error::invalid_type vs invalid_value
                    if "12invalid_type" in name and "serde_json" in name and len(slots) >= 2:
                        sl = disambiguate_invalid_value_slot(img, slots, b"invalid type: ")
                        ext_plan[(k, name)] = (sl, "ext_func_got_disambiguated")
                        continue
                    if "13invalid_value" in name and "serde_json" in name and len(slots) >= 2:
                        sl = disambiguate_invalid_value_slot(img, slots, b"invalid value: ")
                        ext_plan[(k, name)] = (sl, "ext_func_got_disambiguated")
                        continue
                    # Check if any candidate is inside anchored z_vendor/serde_json crate span
                    if "serde_json" in name and len(slots) != 1:
                        sj_cands = [c for c in cands if sj_crate_lo <= c < sj_crate_hi]
                        sj_slots = [sl for c in sj_cands for sl in img.got_by_target.get(c, [])]
                        if len(sj_slots) == 1:
                            ext_plan[(k, name)] = (sj_slots[0], "serde_json_crate_span_got")
                            continue
                    # For parse_long_integer (StrRead vs SliceRead): check if single cand is outside sj_crate
                    if "18parse_long_integer" in name and "serde_json" in name:
                        # Match directly inside sj_crate_lo..sj_crate_hi using StrRead::parse_long_integer size/shape
                        sj_slots_pl = []
                        for fva in sorted(img.frames):
                            if sj_crate_lo <= fva < sj_crate_hi and len(img.got_by_target.get(fva, [])) == 1:
                                body = img.text_slice(fva, img.frames[fva])
                                # parse_long_integer uniquely checks 0x20 / 0x09 / 0x0a / 0x0d and calls parse_decimal_overflow/parse_exponent_overflow
                                if len(body) == len(dobj.section(dsh)) or (
                                    b"\x48\x83\xf8\x13" in body and b"\x48\x6b" in body
                                ):
                                    sj_slots_pl.append((fva, img.got_by_target[fva][0]))
                        # Better: check if dobj itself matched a single slot inside sj_crate first
                        sj_cands = [c for c in cands if sj_crate_lo <= c < sj_crate_hi]
                        if len(sj_cands) == 1 and len(img.got_by_target.get(sj_cands[0], [])) == 1:
                            ext_plan[(k, name)] = (img.got_by_target[sj_cands[0]][0], "serde_json_crate_span_got")
                            continue
                        # Otherwise leave open rather than picking SliceRead copy outside sj_crate!
                        continue
                    if len(slots) == 1:
                        ext_plan[(k, name)] = (slots[0], "ext_func_got")
                        continue
                elif k in (2, 4):
                    if len(cands) == 1:
                        ext_plan[(k, name)] = (cands[0], "ext_func_unique")
                        continue
                    if len(cands) > 1 and (
                        "fix_position" in name
                        or "do_reserve_and_handle" in name
                        or "12invalid_type" in name
                        or ("6custom" in name and "serde_json" in name)
                    ):
                        ext_multi_func[(k, name)] = (cands, "ext_func_nearest")
                        continue
            elif dsym["type"] == 1:
                payload = dobj.section(dsh)[dsym["value"] : dsym["value"] + dsym["size"]]
                ro_hits = img.find_ro_all(payload)
                if k == 9:
                    slots = [sl for h in ro_hits for sl in img.got_by_target.get(h, [])]
                    if len(slots) == 1:
                        ext_plan[(k, name)] = (slots[0], "rodata_obj_got")
                        continue
                elif k == 2:
                    if len(ro_hits) == 1:
                        ext_plan[(k, name)] = (ro_hits[0], "rodata_literal_unique")
                        continue
                    if len(payload) == 4:
                        cst4_hits = img.find_ro_all(payload, align=4, lo=cst4_lo, hi=cst4_hi)
                        if len(cst4_hits) == 1:
                            ext_plan[(k, name)] = (cst4_hits[0], "rodata_cst4_pool")
                            continue
                    if len(payload) == 8:
                        cst8_hits = img.find_ro_all(payload, align=8, lo=cst8_lo, hi=cst8_hi)
                        if len(cst8_hits) == 1:
                            ext_plan[(k, name)] = (cst8_hits[0], "rodata_cst8_pool")
                            continue

    # Check StrRead::parse_str (0x5c56b60) and parse_long_integer (0x5c51b90) inside sj_crate_lo..sj_crate_hi
    # ONLY if their compiled .o body from serde_json matches uniquely (zero guessing)!
    # Also check if serde_json StrRead::parse_str is in RE-002-node115-thinlto-std-vendor-census / byte-windows
    bw_by_start = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
    for k, name in sorted(ext_keys):
        if (k, name) in ext_plan or (k, name) in ext_multi_func:
            continue
        if k == 9 and "StrRead" in name and "9parse_str" in name:
            # Verify via existing matched non-measured window in sj_crate_lo..sj_crate_hi whose label names StrRead::parse_str
            hits = [
                (va, img.got_by_target[va][0])
                for va, w in bw_by_start.items()
                if sj_crate_lo <= va < sj_crate_hi
                and va not in measured_all
                and "StrRead" in w.get("label", "")
                and "parse_str" in w.get("label", "")
                and len(img.got_by_target.get(va, [])) == 1
            ]
            if len(hits) == 1:
                ext_plan[(k, name)] = (hits[0][1], "pinned_serde_json_crate_got")
        elif k == 9 and "18parse_long_integer" in name and "serde_json" in name:
            hits = [
                (va, img.got_by_target[va][0])
                for va, w in bw_by_start.items()
                if sj_crate_lo <= va < sj_crate_hi
                and va not in measured_all
                and "18parse_long_integer" in w.get("label", "")
                and len(img.got_by_target.get(va, [])) == 1
            ]
            if len(hits) == 1:
                ext_plan[(k, name)] = (hits[0][1], "pinned_serde_json_crate_got")

    # Step 4: Resolve EVERY relocation in all 38 target windows (excluding 0x1778770 which is already raw-equal)
    def resolve_section_symbol(caller_va: int, oname: str, k: int, sym: dict, add: int) -> tuple[int, str] | None:
        obj = objs[oname]
        sname = sym["name"]
        shndx = sym["shndx"]

        # 4a. Undefined external symbol
        if shndx == 0:
            if (k, sname) in ext_plan:
                return ext_plan[(k, sname)]
            if (k, sname) in ext_multi_func:
                cands, basis = ext_multi_func[(k, sname)]
                ordered = sorted(cands, key=lambda v: abs(v - caller_va))
                require(len(ordered) == 1 or abs(ordered[0] - caller_va) < abs(ordered[1] - caller_va), "tie")
                return ordered[0], basis
            return None

        secname = obj.secname[shndx]

        # 4b. Defined function in same object
        if sym["type"] == 2 or secname.startswith(".text."):
            if not sname and shndx in obj.func_of:
                fs = obj.func_of[shndx]
                sname = obj.syms[fs]["name"] if isinstance(fs, int) else fs
            if sname in cgu_sym_to_vas:
                vas = cgu_sym_to_vas[sname]
                fva = min(vas, key=lambda v: abs(v - caller_va))
                if k == 9:
                    require(len(img.got_by_target[fva]) == 1, f"expected 1 GOT slot for {sname}")
                    return img.got_by_target[fva][0], "cgu_export_got"
                return fva, "cgu_func"
            if k == 4 and "10peek_error17h" in sname and "serde_json2de" in sname:
                return residual_pair["peek_error"], "cgu_residual_pair_body"
            if k == 4 and "5error17h" in sname and "serde_json2de21Deserializer" in sname:
                return residual_pair["error"], "cgu_residual_pair_body"
            if k in (2, 4):
                cgu_cands = img.match_fde_candidates(obj, shndx, exclude=set())
                cgu_in = [c for c in cgu_cands if CGU_LO <= c < CGU_HI]
                if len(cgu_in) == 1:
                    return cgu_in[0], "cgu_func"
                if len(cgu_in) > 1:
                    ordered = sorted(cgu_in, key=lambda v: abs(v - caller_va))
                    if abs(ordered[0] - caller_va) < abs(ordered[1] - caller_va):
                        return ordered[0], "cgu_func_nearest"
            cands = img.match_fde_candidates(obj, shndx, exclude=measured_all)
            if k == 9:
                slots = [sl for c in cands for sl in img.got_by_target.get(c, [])]
                if len(slots) == 1:
                    return slots[0], "local_func_got"
            elif k in (2, 4):
                if len(cands) == 1:
                    return cands[0], "local_func_unique"
                if len(cands) > 1:
                    ordered = sorted(cands, key=lambda v: abs(v - caller_va))
                    if abs(ordered[0] - caller_va) < abs(ordered[1] - caller_va):
                        return ordered[0], "local_func_nearest"
            return None

        # 4c. Jump table in .rodata
        if k == 2 and (oname, shndx) in jt_va_by_key:
            return jt_va_by_key[(oname, shndx)], "jump_table"

        # 4d. .rodata literal / constant
        if k == 2 and secname.startswith(".rodata"):
            sec_bytes = obj.section(shndx)
            pos = sym["value"]
            size = sym["size"]
            if not size:
                if secname.startswith(".rodata.cst") and secname[11:].isdigit():
                    size = int(secname[11:])
                elif secname == ".rodata.str1.1":
                    nul = sec_bytes.find(b"\x00", pos)
                    size = (nul - pos + 1) if nul >= 0 else (len(sec_bytes) - pos)
                else:
                    size = len(sec_bytes) - pos
            payload = sec_bytes[pos : pos + size]
            # AwsName::fmt 79 strings from verified 0x6410ce8 table
            if caller_va == 0x1774E60 and payload in cgu_aws_str_ptrs:
                return cgu_aws_str_ptrs[payload], "aws_name_table_str"
            # Globally unique in .rodata
            align = 16 if secname == ".rodata.cst16" else (8 if secname == ".rodata.cst8" else (4 if secname == ".rodata.cst4" else 1))
            hits = img.find_ro_all(payload, align=align)
            if len(hits) == 1:
                return hits[0], "rodata_literal_unique"
            # Unique inside anchored CGU or Chain::fmt .rodata block
            ro_lo, ro_hi = (chain_ro_lo, chain_ro_hi) if caller_va == CHAIN_FMT_VA else (cgu_ro_lo, cgu_ro_hi)
            cgu_hits = img.find_ro_all(payload, align=1, lo=ro_lo, hi=ro_hi)
            if len(cgu_hits) == 1:
                return cgu_hits[0], "rodata_cgu_block"
            # Unique inside anchored .rodata.cst8 / .rodata.cst4 merge pool
            if align == 8:
                p_hits = img.find_ro_all(payload, align=8, lo=cst8_lo, hi=cst8_hi)
                if len(p_hits) == 1:
                    return p_hits[0], "rodata_cst8_pool"
            if align == 4:
                p_hits = img.find_ro_all(payload, align=4, lo=cst4_lo, hi=cst4_hi)
                if len(p_hits) == 1:
                    return p_hits[0], "rodata_cst4_pool"
            return None

        # 4e. .data.rel.ro descriptor / vtable / 79-entry AwsName table
        if k == 2 and secname.startswith(".data.rel.ro"):
            sec_bytes = obj.section(shndx)
            sec_rels = obj.rel.get(shndx, [])
            # 79-entry AwsName (&str) slice (1,264 bytes, 79 relocs)
            if len(sec_bytes) == 79 * 16 and len(sec_rels) == 79:
                return cgu_aws_table_va, "relro_aws_table"
            # 24-byte Location descriptor (NO path rewrite, NO line renumbering!)
            if len(sec_bytes) == 24 and len(sec_rels) == 1 and sec_rels[0][0] == 0 and sec_rels[0][1] == 1:
                _, _, r_ix, r_add = sec_rels[0]
                rsym = obj.syms[r_ix]
                ln, line, col = struct.unpack_from("<QII", sec_bytes, 8)
                p_off = rsym["value"] + r_add
                path_str = obj.section(rsym["shndx"])[p_off : p_off + ln].decode("utf-8", "replace")
                hits = img.find_location(path_str, line, col)
                if len(hits) == 1:
                    return hits[0], "relro_location_exact"
                cgu_hits = [h for h in hits if cgu_relro_lo <= h < cgu_relro_hi]
                if len(cgu_hits) == 1:
                    return cgu_hits[0], "relro_location_cgu_block"
                # Vendor serde_json paths differ from crates.io: honestly leave unplaced!
                return None
            # 32-byte Rust trait vtable: (drop_ptr, size, align, method_ptr)
            if len(sec_bytes) == 32:
                sz, al = struct.unpack_from("<QQ", sec_bytes, 8)
                rel_by_at = {at: (ix, ad) for at, rk, ix, ad in sec_rels if rk == 1}
                drop_va = None
                method_va = None
                if 0 in rel_by_at:
                    ds = obj.syms[rel_by_at[0][0]]
                    dname = ds["name"]
                    if not dname and ds["shndx"] in obj.func_of:
                        fs = obj.func_of[ds["shndx"]]
                        dname = obj.syms[fs]["name"] if isinstance(fs, int) else fs
                    if ds["shndx"]:
                        dcands = [c for c in img.match_fde_candidates(obj, ds["shndx"], exclude=set()) if CGU_LO <= c < CGU_HI]
                        if len(dcands) == 1:
                            drop_va = dcands[0]
                    if drop_va is None and dname in cgu_sym_to_vas and len(cgu_sym_to_vas[dname]) == 1:
                        drop_va = cgu_sym_to_vas[dname][0]
                    if drop_va is None:
                        return None
                if 24 in rel_by_at:
                    ms = obj.syms[rel_by_at[24][0]]
                    mname = ms["name"]
                    if not mname and ms["shndx"] in obj.func_of:
                        fs = obj.func_of[ms["shndx"]]
                        mname = obj.syms[fs]["name"] if isinstance(fs, int) else fs
                    if mname in cgu_sym_to_vas and len(cgu_sym_to_vas[mname]) == 1:
                        method_va = cgu_sym_to_vas[mname][0]
                vhits = img.find_vtable(drop_va, sz, al, method_va)
                if len(vhits) == 1:
                    return vhits[0], "relro_vtable_exact"
            return None

        return None

    # Execute placement on all 38 non-raw-equal windows, recording predictions, comparisons, and negative controls
    linked_blob = bytearray()
    records = []
    delta_windows = []
    basis_counts = Counter()
    total_placed = 0
    total_residual = 0
    total_bytes = 0
    raw_before = 0
    raw_after = 0
    newly_raw_equal = 0
    shift_controls_checked = 0
    bitflip_controls_checked = 0
    peek_swap_failed = 0
    aws_table_swap_failed = 0

    for w in cgu_windows:
        va, end = w["start"], w["end"]
        if w.get("relocations") is None:
            continue
        oname, sh, sname, raw, rels = win_objs[va]
        obj = objs[oname]
        t_bytes = img.text_slice(va, end)
        orig_rels = [{"offset": at, "kind": k, "width": 4, "addend": add} for at, k, _, add in rels]
        cmp_before = compare(raw, t_bytes, orig_rels)
        require(cmp_before["relocation_qualified"], f"baseline not relocation_qualified at {hex(va)}")

        placed_code = bytearray(raw)
        placed_fields = []
        residual_rels = []

        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            require(raw[at : at + 4] == b"\x00\x00\x00\x00", f"non-zero source reloc slot at {hex(va)}+{at}")
            resolved = resolve_section_symbol(va, oname, k, sym, add)
            if resolved is None:
                residual_rels.append({"offset": at, "kind": k, "width": 4, "addend": add})
                continue
            dst_va, basis = resolved
            disp = dst_va + add - (va + at)
            struct.pack_into("<i", placed_code, at, disp)
            placed_fields.append(
                {
                    "offset": at,
                    "kind": k,
                    "addend": add,
                    "destination": dst_va,
                    "basis": basis,
                    "symbol": sym["name"] or obj.secname[sym["shndx"]],
                }
            )
            basis_counts[basis] += 1

        placed_bytes = bytes(placed_code)
        cmp_after = compare(placed_bytes, t_bytes, residual_rels)
        require(
            cmp_after["relocation_qualified"] and not cmp_after["non_relocation_difference_offsets"],
            f"placement mismatch at {hex(va)} ({w['id']}): diffs={cmp_after['non_relocation_difference_offsets']}",
        )

        # Negative Control 1: Reversibility (zeroing placed fields reproduces exact raw compiled .o bytes)
        reversed_buf = bytearray(placed_bytes)
        for pf in placed_fields:
            reversed_buf[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(bytes(reversed_buf) == raw, f"reversibility failed at {hex(va)}")

        # Negative Control 2: Shifting every single placed displacement by +8 MUST fail!
        for pf in placed_fields:
            mut = bytearray(placed_bytes)
            orig_disp = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_disp + 8)
            bad = compare(bytes(mut), t_bytes, residual_rels)
            require(not bad["relocation_qualified"], f"+8 shift unexpectedly passed at {hex(va)}+{pf['offset']}")
            shift_controls_checked += 1

        # Negative Control 3: Swapping peek_error <-> error MUST fail every call site!
        for pf in placed_fields:
            if pf["basis"] == "cgu_residual_pair_body":
                other_va = (
                    residual_pair["error"]
                    if pf["destination"] == residual_pair["peek_error"]
                    else residual_pair["peek_error"]
                )
                mut = bytearray(placed_bytes)
                struct.pack_into("<i", mut, pf["offset"], other_va + pf["addend"] - (va + pf["offset"]))
                bad = compare(bytes(mut), t_bytes, residual_rels)
                require(not bad["relocation_qualified"], f"peek_error/error swap passed at {hex(va)}+{pf['offset']}")
                peek_swap_failed += 1

        # Negative Control 4: Swapping 0x6410ce8 <-> 0x63f8788 MUST fail!
        for pf in placed_fields:
            if pf["basis"] == "relro_aws_table":
                mut = bytearray(placed_bytes)
                struct.pack_into("<i", mut, pf["offset"], other_aws_table_va + pf["addend"] - (va + pf["offset"]))
                bad = compare(bytes(mut), t_bytes, residual_rels)
                require(not bad["relocation_qualified"], f"aws_table swap passed at {hex(va)}+{pf['offset']}")
                aws_table_swap_failed += 1
            elif pf["basis"] == "aws_name_table_str":
                # Find the matching name and swap to other_aws_str_ptrs
                nm = next(n for n, p in cgu_aws_str_ptrs.items() if p == pf["destination"])
                if other_aws_str_ptrs[nm] != pf["destination"]:
                    mut = bytearray(placed_bytes)
                    struct.pack_into("<i", mut, pf["offset"], other_aws_str_ptrs[nm] + pf["addend"] - (va + pf["offset"]))
                    bad = compare(bytes(mut), t_bytes, residual_rels)
                    require(not bad["relocation_qualified"], f"aws_name_str swap passed at {hex(va)}+{pf['offset']}")
                    aws_table_swap_failed += 1

        # Negative Control 5: Single-bit flip in first non-relocation byte MUST fail!
        residual_mask = {o for r in residual_rels for o in range(r["offset"], r["offset"] + 4)}
        flip_pos = next(i for i in range(len(placed_bytes)) if i not in residual_mask)
        mut = bytearray(placed_bytes)
        mut[flip_pos] ^= 1
        bad = compare(bytes(mut), t_bytes, residual_rels)
        require(not bad["relocation_qualified"], f"1-bit corruption passed at {hex(va)}+{flip_pos}")
        bitflip_controls_checked += 1

        offset_in_blob = len(linked_blob)
        linked_blob.extend(placed_bytes)
        rec_idx = len(records)

        total_placed += len(placed_fields)
        total_residual += len(residual_rels)
        total_bytes += len(t_bytes)
        raw_before += cmp_before["raw_equal_bytes"]
        raw_after += cmp_after["raw_equal_bytes"]
        if cmp_after["raw_equal"]:
            newly_raw_equal += 1

        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "constants",
                "start": va,
                "end": end,
                "length": end - va,
                "object": oname,
                "symbol": sname,
                "source_offset": offset_in_blob,
                "raw_compiled_sha256": digest(raw),
                "source_body_sha256": digest(placed_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_before": cmp_before["raw_equal_bytes"],
                "raw_equal_after": cmp_after["raw_equal_bytes"],
                "raw_equal": cmp_after["raw_equal"],
                "placed_count": len(placed_fields),
                "residual_count": len(residual_rels),
                "placed_fields": placed_fields,
                "relocations": residual_rels,
            }
        )

        # Build byte-windows.json upsert entry preserving prior_candidate
        packet_rel = str(HERE.relative_to(ROOT))
        prior = {k: v for k, v in w.items() if k != "prior_candidate"}
        new_entry = {
            "id": w["id"],
            "label": w["label"],
            "component": "constants",
            "target": "node115",
            "start": va,
            "end": end,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{packet_rel}/linked-code.bin",
                "encoding": "binary",
                "offset": offset_in_blob,
                "length": end - va,
                "body_sha256": digest(placed_bytes),
            },
            "source_kind": "first-party clean-room rebuild (relocations placed)",
            "boundary_basis": (
                "Exact node #115 .text FDE rebuilt with rustc 1.95.0 ThinLTO + tikv-jemallocator "
                f"and {len(placed_fields)}/{len(rels)} independently derived relocation placements"
            ),
            "evidence": f"{packet_rel}/linked-comparison.json",
            "relocations": (
                None
                if not residual_rels
                else {
                    "path": f"{packet_rel}/linked-comparison.json",
                    "pointer": ["records", rec_idx, "relocations"],
                }
            ),
            "prior_candidate": prior,
        }
        if "dependency" in w:
            new_entry["dependency"] = w["dependency"]
        delta_windows.append(new_entry)

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    comparison = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3909,
        "component": "constants",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "rustc_version": rustc_ver,
        "summary": {
            "windows_processed": len(records),
            "already_raw_equal_skipped": sum(1 for w in cgu_windows if w.get("relocations") is None),
            "first_party_windows_processed": sum(1 for w in delta_windows if "dependency" not in w),
            "dependency_windows_processed": sum(1 for w in delta_windows if "dependency" in w),
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": raw_before,
            "raw_equal_bytes_after": raw_after,
            "newly_raw_equal_windows": newly_raw_equal,
            "newly_raw_equal_first_party_windows": sum(
                1 for r, d in zip(records, delta_windows) if r["raw_equal"] and "dependency" not in d
            ),
            "newly_raw_equal_dependency_windows": sum(
                1 for r, d in zip(records, delta_windows) if r["raw_equal"] and "dependency" in d
            ),
            "partial_windows_remaining": len(records) - newly_raw_equal,
            "placed_relocations": total_placed,
            "residual_relocations": total_residual,
            "placement_basis_counts": dict(sorted(basis_counts.items())),
            "negative_controls": {
                "reversibility_windows_verified": len(records),
                "plus8_shift_controls_failed": shift_controls_checked,
                "peek_error_swap_controls_failed": peek_swap_failed,
                "aws_table_swap_controls_failed": aws_table_swap_failed,
                "one_bit_corruption_controls_failed": bitflip_controls_checked,
            },
        },
        "records": records,
    }
    predictions = {
        "target_sha256": TARGET_SHA256,
        "anchors": {
            "cgu_relro_span": [hex(cgu_relro_lo), hex(cgu_relro_hi)],
            "cgu_rodata_span": [hex(cgu_ro_lo), hex(cgu_ro_hi)],
            "cst8_pool_span": [hex(cst8_lo), hex(cst8_hi)],
            "cst4_pool_span": [hex(cst4_lo), hex(cst4_hi)],
            "serde_json_crate_span": [hex(sj_crate_lo), hex(sj_crate_hi)],
            "cgu_aws_table_va": hex(cgu_aws_table_va),
            "other_aws_table_va": hex(other_aws_table_va),
            "cgu_residual_pair": {k: hex(v) for k, v in residual_pair.items()},
            "jump_tables": jt_records,
            "first_party_locations": {
                "aws_name.rs:295:44": hex(loc_aws_1[0]),
                "aws_name.rs:295:68": hex(loc_aws_2[0]),
                "static_config.rs:61:17": hex(loc_sc_1[0]),
                "static_config.rs:24:9": hex(loc_sc_2[0]),
            },
        },
        "external_bindings": [
            {"kind": k, "symbol": sym, "destination": hex(va), "basis": basis}
            for (k, sym), (va, basis) in sorted(ext_plan.items())
        ],
    }
    return comparison, predictions, bytes(linked_blob), delta_windows


def check_committed(img: NodeImage) -> dict:
    """Fast offline verification of committed linked-code.bin + linked-comparison.json against node #115."""
    comp = json.loads((HERE / "linked-comparison.json").read_text(encoding="utf-8"))
    blob = (HERE / "linked-code.bin").read_bytes()
    require(comp["target_sha256"] == TARGET_SHA256, "comparison target sha256 mismatch")
    shift_checked = 0
    for rec in comp["records"]:
        va, end = rec["start"], rec["end"]
        t_bytes = img.text_slice(va, end)
        require(digest(t_bytes) == rec["target_body_sha256"], f"target digest mismatch at {hex(va)}")
        code = blob[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        require(digest(code) == rec["source_body_sha256"], f"source digest mismatch at {hex(va)}")
        res = compare(code, t_bytes, rec["relocations"])
        require(res["relocation_qualified"] and not res["non_relocation_difference_offsets"], f"compare failed at {hex(va)}")
        require(res["raw_equal"] == rec["raw_equal"], f"raw_equal flag mismatch at {hex(va)}")
        # Reversibility check
        rev = bytearray(code)
        for pf in rec["placed_fields"]:
            rev[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(digest(bytes(rev)) == rec["raw_compiled_sha256"], f"reversibility failed at {hex(va)}")
        # +8 shift control on every placed relocation
        for pf in rec["placed_fields"]:
            mut = bytearray(code)
            orig_disp = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_disp + 8)
            bad = compare(bytes(mut), t_bytes, rec["relocations"])
            require(not bad["relocation_qualified"], f"+8 shift passed at {hex(va)}+{pf['offset']}")
            shift_checked += 1
        # 1-bit non-reloc corruption control
        rmask = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + 4)}
        fp = next(i for i in range(len(code)) if i not in rmask)
        mut = bytearray(code)
        mut[fp] ^= 1
        bad = compare(bytes(mut), t_bytes, rec["relocations"])
        require(not bad["relocation_qualified"], f"1-bit corruption passed at {hex(va)}+{fp}")
    require(shift_checked == comp["summary"]["placed_relocations"], "shift control count mismatch")
    return comp["summary"]


def main() -> None:
    ap = argparse.ArgumentParser(description="RE-015 global_constants CGU + Chain::fmt relocation placement")
    ap.add_argument("--objects", type=Path, help="Path to ThinLTO target/release/deps directory")
    ap.add_argument("--chain-fmt-obj", type=Path, help="Path to compiled chain_fmt.o")
    ap.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    ap.add_argument("--write", action="store_true", help="Write linked-code.bin, linked-comparison.json, predictions.json")
    ap.add_argument("--delta-out", type=Path, help="Write byte-windows delta JSON to this path")
    ap.add_argument("--check", action="store_true", help="Verify committed outputs against node #115 ELF")
    args = ap.parse_args()

    img = NodeImage()
    if args.check:
        summary = check_committed(img)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return

    require(args.objects is not None and args.chain_fmt_obj is not None, "--objects and --chain-fmt-obj required")
    objs, prefix, obj_hashes = load_objects(args.objects, args.chain_fmt_obj)
    comparison, predictions, blob, delta_windows = build_plan_and_link(img, objs, args.registry)
    predictions["objects"] = obj_hashes
    predictions["thinlto_prefix"] = prefix

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    pred_bytes = (json.dumps(predictions, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (HERE / "linked-code.bin").write_bytes(blob)
        (HERE / "linked-comparison.json").write_bytes(comp_bytes)
        (HERE / "predictions.json").write_bytes(pred_bytes)
    else:
        require((HERE / "linked-code.bin").read_bytes() == blob, "linked-code.bin differs from rebuild")
        require((HERE / "linked-comparison.json").read_bytes() == comp_bytes, "linked-comparison.json differs")
        require((HERE / "predictions.json").read_bytes() == pred_bytes, "predictions.json differs")

    if args.delta_out is not None:
        packet_rel = str(HERE.relative_to(ROOT))
        delta = {
            "schema_version": 1,
            "work_item": HERE.name,
            "issue": 3909,
            "operation": "upsert",
            "evidence_sha256": {
                f"{packet_rel}/linked-code.bin": digest(blob),
                f"{packet_rel}/linked-comparison.json": digest(comp_bytes),
            },
            "windows": delta_windows,
        }
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps(comparison["summary"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
