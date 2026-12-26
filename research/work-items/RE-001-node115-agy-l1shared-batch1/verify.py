#!/usr/bin/env python3
"""Offline rebuild and verification for RE-001-node115-agy-l1shared-batch1.

Rebuilds five complete node #115 .eh_frame FDEs owned by l1-shared:
  - 0x3dd47d0..0x3dd4b12 (834 B): Vec<&()>::from_iter (L1Map 10-key collector, 40 B row stride; sole caller 0x368eeb0)
  - 0x5b86f80..0x5b872c2 (834 B): Vec<&K>::from_iter (L1Map 10-key collector, 272 B row stride)
  - 0x3dbb3a0..0x3dbb6af (783 B): Vec<&Address>::from_iter (L1Map 10-key collector, 64 B row stride; caller 0x368fa30)
  - 0x4194c60..0x4194e50 (496 B): rmp_serde Serializer<Vec<u8>, StructMapConfig>::collect_seq (L1Map<NoVoter, ()>; sole caller 0x367aca0)
  - 0x412c4c0..0x412c6b9 (505 B): rmp_serde Serializer<&mut BufWriter<File>, StructMapConfig>::collect_seq (L1Map<NoVoter, ()>)

The captured node #115 ELF is read as data only and never executed.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    {
        "id": "node115-agy-l1shared-collect-3dd47d0",
        "probe": "probe_collect",
        "caller_sym": "a3dd47d0",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x3dd47d0,
        "end": 0x3dd4b12,
        "label": "l1-shared: alloc Vec<&()>::from_iter over L1Map::iter().take(10) (40-byte compact row stride; sole caller 0x368eeb0 RawSignatureTracker::add) (0x3dd47d0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-5b86f80",
        "probe": "probe_collect",
        "caller_sym": "a5b86f80",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x5b86f80,
        "end": 0x5b872c2,
        "label": "l1-shared: alloc Vec<&K>::from_iter over L1Map::iter().take(10) (272-byte compact row stride; stand-in 232-byte key layout witness) (0x5b86f80)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-3dbb3a0",
        "probe": "probe_collect",
        "caller_sym": "a3dbb3a0",
        "callee_hint": "SpecFromIter",
        "component": "l1-shared",
        "dependency": "rust-alloc",
        "start": 0x3dbb3a0,
        "end": 0x3dbb6af,
        "label": "l1-shared: alloc Vec<&Address>::from_iter over L1Map::iter().take(10) (64-byte compact row stride; caller 0x368fa30 RawSignatureTracker::add) (0x3dbb3a0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_collect (std-only, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-seq-4194c60",
        "probe": "probe_cseq",
        "caller_sym": "ser_owned",
        "callee_hint": "collect_seq",
        "component": "l1-shared",
        "dependency": "vendored-crates",
        "start": 0x4194c60,
        "end": 0x4194e50,
        "label": "l1-shared: <&mut rmp_serde::encode::Serializer<Vec<u8>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (sole caller 0x367aca0 ValueState<B32, NoVoter, ()>::serialize) (0x4194c60)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_cseq (vendored rmp 0.8.14 / rmp-serde 1.3.0 / serde 1.0.229, 0 crates.io deps)",
    },
    {
        "id": "node115-agy-l1shared-collect-seq-412c4c0",
        "probe": "probe_cseq",
        "caller_sym": "ser_bufw",
        "callee_hint": "collect_seq",
        "component": "l1-shared",
        "dependency": "vendored-crates",
        "start": 0x412c4c0,
        "end": 0x412c6b9,
        "label": "l1-shared: <&mut rmp_serde::encode::Serializer<&mut BufWriter<File>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (0x412c4c0)",
        "source_kind": "rustc 1.95.0 ThinLTO clean-room probe_cseq (vendored rmp 0.8.14 / rmp-serde 1.3.0 / serde 1.0.229, 0 crates.io deps)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf(buf: bytes):
    assert buf[:4] == b"\x7fELF" and buf[4] == 2 and buf[5] == 1, "not ELF64 LE"
    e_shoff, = struct.unpack_from("<Q", buf, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", buf, off)
        raw_secs.append(fields)
    shstr_off = raw_secs[e_shstrndx][4]
    sections = {}
    for idx, f in enumerate(raw_secs):
        end = buf.index(b"\x00", shstr_off + f[0])
        name = buf[shstr_off + f[0]:end].decode()
        sections[name] = {
            "index": idx,
            "type": f[1],
            "flags": f[2],
            "addr": f[3],
            "offset": f[4],
            "size": f[5],
            "link": f[6],
            "info": f[7],
            "entsize": f[9],
        }
    return sections, raw_secs


def read_va(buf: bytes, sections: dict, va: int, size: int) -> bytes:
    for s in sections.values():
        if s["addr"] and s["type"] != 8 and s["addr"] <= va and va + size <= s["addr"] + s["size"]:
            o = s["offset"] + (va - s["addr"])
            return buf[o:o + size]
    raise KeyError(f"unmapped VA 0x{va:x}..0x{va+size:x}")


def parse_rela(buf: bytes, sections: dict, raw_secs: list, sec_name: str):
    sec = sections[sec_name]
    sym_sec = raw_secs[sec["link"]]
    str_sec = raw_secs[sym_sec[6]]
    str_off = str_sec[4]
    sym_off, sym_ent = sym_sec[4], sym_sec[9]
    out = []
    for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, pos)
        r_type = r_info & 0xffffffff
        r_sym = r_info >> 32
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, sym_off + r_sym * sym_ent)
        end = buf.index(b"\x00", str_off + st_name)
        sym_name = buf[str_off + st_name:end].decode()
        out.append({
            "r_offset": r_offset,
            "r_type": r_type,
            "r_addend": r_addend,
            "sym_name": sym_name,
            "sym_value": st_value,
            "sym_size": st_size,
            "sym_type": st_info & 0xf,
        })
    return out


def parse_dynsym_relas(buf: bytes, sections: dict):
    got_map = {}
    if ".rela.dyn" in sections:
        sec = sections[".rela.dyn"]
        for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, pos)
            if (r_info & 0xffffffff) == 8:  # R_X86_64_RELATIVE
                got_map[r_offset] = r_addend
    return got_map


def parse_symtab(buf: bytes, sections: dict, raw_secs: list):
    sec = sections[".symtab"]
    str_sec = raw_secs[sec["link"]]
    str_off = str_sec[4]
    by_name = {}
    by_va = {}
    for pos in range(sec["offset"], sec["offset"] + sec["size"], sec["entsize"]):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", buf, pos)
        if (st_info & 0xf) != 2 or st_size == 0:  # STT_FUNC
            continue
        end = buf.index(b"\x00", str_off + st_name)
        name = buf[str_off + st_name:end].decode()
        by_name[name] = (st_value, st_size)
        by_va.setdefault(st_value, []).append((name, st_size))
    return by_name, by_va


def build_probe(probe_dir: Path, bin_name: str, target_dir: Path, run_tests: bool):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_INCREMENTAL="0")
    common = ["--offline", "--locked", "-j", "4", "--manifest-path", str(probe_dir / "Cargo.toml")]
    subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--bin", bin_name, "--release", *common, "--",
         "-C", "link-arg=-Wl,--emit-relocs"],
        check=True, env=env,
    )
    if run_tests:
        subprocess.run(["cargo", "+1.95.0", "test", *common], check=True, env=env)
    return (target_dir / "release" / bin_name).read_bytes()


def verify_build(node_bytes: bytes, node_secs: dict, node_got: dict, fde_map: dict, target_root: Path, run_tests: bool):
    bins = {
        "probe_collect": build_probe(PACKET / "probe_collect", "agy_l1shared_collect_probe", target_root / "collect", run_tests),
        "probe_cseq": build_probe(PACKET / "probe_cseq", "agy_l1shared_cseq_probe", target_root / "cseq", run_tests),
    }
    parsed = {}
    for pname, bdata in bins.items():
        secs, raw = parse_elf(bdata)
        relas = parse_rela(bdata, secs, raw, ".rela.text")
        by_name, by_va = parse_symtab(bdata, secs, raw)
        parsed[pname] = (bdata, secs, relas, by_name, by_va)

    bodies = bytearray()
    records = []
    for spec in WINDOWS:
        start, end = spec["start"], spec["end"]
        size = end - start
        assert fde_map.get(start) == end, f"0x{start:x}..0x{end:x} is not an exact #115 .eh_frame FDE (got {fde_map.get(start)})"
        target_body = read_va(node_bytes, node_secs, start, size)

        bdata, psecs, relas, by_name, by_va = parsed[spec["probe"]]
        matches = [v for k, v in by_name.items() if k == spec["caller_sym"] or f"{len(spec['caller_sym'])}{spec['caller_sym']}" in k]
        assert len(matches) >= 1, f"caller {spec['caller_sym']}: {matches}"
        candidates = []
        for c_va, c_sz in matches:
            for r in relas:
                if c_va <= r["r_offset"] < c_va + c_sz and r["r_type"] == 4 and spec["callee_hint"] in r["sym_name"]:
                    p_va, p_sz = r["sym_value"], r["sym_size"]
                    if p_sz == size and (p_va, r["sym_name"]) not in candidates:
                        candidates.append((p_va, r["sym_name"]))
        assert len(candidates) >= 1, f"{spec['id']}: expected >=1 size-matched callee for {spec['caller_sym']}, got {candidates}"
        p_va, p_sym = candidates[0]
        source_body = read_va(bdata, psecs, p_va, size)

        fn_relas = sorted(
            [r for r in relas if p_va <= r["r_offset"] < p_va + size],
            key=lambda r: r["r_offset"],
        )
        reloc_rows = []
        for r in fn_relas:
            off = r["r_offset"] - p_va
            assert r["r_type"] in (2, 4, 9, 41, 42), f"unexpected reloc type {r['r_type']}"
            disp = struct.unpack_from("<i", target_body, off)[0]
            target_ref = start + off + 4 + disp
            row = {
                "offset": off,
                "width": 4,
                "kind": r["r_type"],
                "addend": r["r_addend"],
                "symbol": r["sym_name"],
                "target": hex(target_ref),
            }
            if r["r_type"] in (9, 41, 42):  # GOTPCREL / GOTPCRELX / REX_GOTPCRELX
                assert target_ref in node_got, f"0x{start:x}+0x{off:x}: GOT slot 0x{target_ref:x} not in #115 .rela.dyn"
                row["got_target"] = hex(node_got[target_ref])
                assert node_got[target_ref] in fde_map, f"GOT target 0x{node_got[target_ref]:x} not a #115 FDE start"
            elif r["r_type"] == 4:  # PLT32
                if r["sym_name"] == "_Unwind_Resume":
                    assert target_ref == 0x63f0a50, f"expected _Unwind_Resume@plt 0x63f0a50, got 0x{target_ref:x}"
                else:
                    assert target_ref in fde_map, f"0x{start:x}+0x{off:x}: PLT32 target 0x{target_ref:x} not a #115 FDE start"
            reloc_rows.append(row)

        comp = compare(source_body, target_body, reloc_rows)
        assert comp["relocation_qualified"] is True and len(comp["non_relocation_difference_offsets"]) == 0, f"{spec['id']}: non-relocation diffs: {comp}"

        # Negative controls (must ALL fail!)
        masked_set = {r["offset"] + k for r in reloc_rows for k in range(r["width"])}
        first_unmasked = next(i for i in range(size) if i not in masked_set)
        bad_body = bytearray(source_body)
        bad_body[first_unmasked] ^= 0x01
        assert compare(bytes(bad_body), target_body, reloc_rows)["relocation_qualified"] is False, "1-bit flip control failed"
        for i in range(len(reloc_rows)):
            omitted = reloc_rows[:i] + reloc_rows[i + 1:]
            assert compare(source_body, target_body, omitted)["relocation_qualified"] is False, f"omitted reloc {i} control failed"
        shifted = [dict(r, offset=r["offset"] - 1) for r in reloc_rows]
        assert compare(source_body, target_body, shifted)["relocation_qualified"] is False, "shifted reloc control failed"
        try:
            compare(source_body[:-1], target_body, reloc_rows)
            raise AssertionError("truncated body control did not fail")
        except ValueError:
            pass

        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": spec["component"],
            "dependency": spec["dependency"],
            "start": start,
            "end": end,
            "size": size,
            "symbol": p_sym,
            "source_offset": len(bodies),
            "target_body_sha256": sha256_bytes(target_body),
            "source_body_sha256": sha256_bytes(source_body),
            "comparison": comp,
            "relocations": reloc_rows,
        }
        bodies.extend(source_body)
        records.append(rec)
    return bytes(bodies), {"target_sha256": TARGET_SHA, "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)", "records": records}


EXPECTED_RECORDS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)', 'records': [{'id': 'node115-agy-l1shared-collect-3dd47d0', 'label': 'l1-shared: alloc Vec<&()>::from_iter over L1Map::iter().take(10) (40-byte compact row stride; sole caller 0x368eeb0 RawSignatureTracker::add) (0x3dd47d0)', 'component': 'l1-shared', 'dependency': 'rust-alloc', 'start': 64833488, 'end': 64834322, 'size': 834, 'symbol': '_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h5696e60d2ffa78f8E', 'source_offset': 0, 'target_body_sha256': '278ec1cfda91ab41da4316fb32848a159fff5ca7b1aaa1114aaf675f2084910c', 'source_body_sha256': 'bd32d2ebf1a0124e3504b1eaaacc009bbf46573f9063eefe27e5217ac8f850bb', 'comparison': {'bytes': 834, 'raw_equal_bytes': 805, 'relocation_bytes': 32, 'non_relocation_bytes': 802, 'equal_non_relocation_bytes': 802, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [101, 102, 103, 104, 295, 296, 297, 298, 305, 306, 307, 564, 565, 566, 567, 712, 713, 714, 792, 793, 794, 795, 823, 824, 825, 830, 831, 832, 833], 'non_relocation_difference_offsets': []}, 'relocations': [{'offset': 101, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17h3a28174994a77f49E.llvm.15944629689304546273', 'target': '0x37cc960'}, {'offset': 295, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 304, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base9je_malloc17h12d2ed0e79b3c8a2E', 'target': '0x64df480', 'got_target': '0x6355830'}, {'offset': 564, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17h3a28174994a77f49E.llvm.15944629689304546273', 'target': '0x37cc960'}, {'offset': 712, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17hd18f32df4eb15ca5E', 'target': '0x43bd910'}, {'offset': 792, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 822, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base11je_sdallocx17h08e8fadd9afb2208E', 'target': '0x64df4a0', 'got_target': '0x635de30'}, {'offset': 830, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '0x63f0a50'}]}, {'id': 'node115-agy-l1shared-collect-5b86f80', 'label': 'l1-shared: alloc Vec<&K>::from_iter over L1Map::iter().take(10) (272-byte compact row stride; stand-in 232-byte key layout witness) (0x5b86f80)', 'component': 'l1-shared', 'dependency': 'rust-alloc', 'start': 95973248, 'end': 95974082, 'size': 834, 'symbol': '_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17hde161dce89cbeae8E', 'source_offset': 834, 'target_body_sha256': '520b339d46ea7f7f6da164e416b614db1b41607a5d9ab251abebc6139a1c80ad', 'source_body_sha256': 'db59fc93b2f3620ba0a0f792b9515d51c9e771673dd109477e66eeb3f5b1f79c', 'comparison': {'bytes': 834, 'raw_equal_bytes': 809, 'relocation_bytes': 32, 'non_relocation_bytes': 802, 'equal_non_relocation_bytes': 802, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [105, 106, 107, 298, 299, 300, 307, 308, 309, 565, 566, 567, 712, 713, 714, 715, 792, 793, 794, 822, 823, 824, 830, 831, 832], 'non_relocation_difference_offsets': []}, 'relocations': [{'offset': 104, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17h107ab4c2fbf86ce3E.llvm.15944629689304546273', 'target': '0x5137e70'}, {'offset': 298, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 307, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base9je_malloc17h12d2ed0e79b3c8a2E', 'target': '0x64df480', 'got_target': '0x6355830'}, {'offset': 564, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17h107ab4c2fbf86ce3E.llvm.15944629689304546273', 'target': '0x5137e70'}, {'offset': 712, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17hd18f32df4eb15ca5E', 'target': '0x5963a10'}, {'offset': 792, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 822, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base11je_sdallocx17h08e8fadd9afb2208E', 'target': '0x64df4a0', 'got_target': '0x635de30'}, {'offset': 830, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '0x63f0a50'}]}, {'id': 'node115-agy-l1shared-collect-3dbb3a0', 'label': 'l1-shared: alloc Vec<&Address>::from_iter over L1Map::iter().take(10) (64-byte compact row stride; caller 0x368fa30 RawSignatureTracker::add) (0x3dbb3a0)', 'component': 'l1-shared', 'dependency': 'rust-alloc', 'start': 64730016, 'end': 64730799, 'size': 783, 'symbol': '_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h171e994d95124102E', 'source_offset': 1668, 'target_body_sha256': 'ab86fe17f9fbc4921213786d6a01463ba90e0cafe3bb3f93a356c1ba1e0f9b20', 'source_body_sha256': 'bb8092ecaef853409e46ee5852f54dcc6ed91cba9612d52f56d7fd65468cfb8a', 'comparison': {'bytes': 783, 'raw_equal_bytes': 752, 'relocation_bytes': 32, 'non_relocation_bytes': 751, 'equal_non_relocation_bytes': 751, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [97, 98, 99, 100, 271, 272, 273, 274, 280, 281, 282, 283, 532, 533, 534, 535, 662, 663, 664, 741, 742, 743, 744, 771, 772, 773, 774, 779, 780, 781, 782], 'non_relocation_difference_offsets': []}, 'relocations': [{'offset': 97, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17hd9c46ace426099beE.llvm.15944629689304546273', 'target': '0x37c6bf0'}, {'offset': 271, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 280, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base9je_malloc17h12d2ed0e79b3c8a2E', 'target': '0x64df480', 'got_target': '0x6355830'}, {'offset': 532, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN4base9tree_next17hd9c46ace426099beE.llvm.15944629689304546273', 'target': '0x37c6bf0'}, {'offset': 662, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17hd18f32df4eb15ca5E', 'target': '0x43bd910'}, {'offset': 741, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 771, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_ZN4base11je_sdallocx17h08e8fadd9afb2208E', 'target': '0x64df4a0', 'got_target': '0x635de30'}, {'offset': 779, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '0x63f0a50'}]}, {'id': 'node115-agy-l1shared-collect-seq-4194c60', 'label': 'l1-shared: <&mut rmp_serde::encode::Serializer<Vec<u8>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (sole caller 0x367aca0 ValueState<B32, NoVoter, ()>::serialize) (0x4194c60)', 'component': 'l1-shared', 'dependency': 'vendored-crates', 'start': 68766816, 'end': 68767312, 'size': 496, 'symbol': '_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as$u20$serde_core..ser..Serializer$GT$11collect_seq17ha170012d8c392b47E', 'source_offset': 2451, 'target_body_sha256': 'cdffc2b9da0c2949aeab6a3039629c7c0acc4c213a913f0ff1c64ea95184bfe9', 'source_body_sha256': '0e0e7ee3f757c048e9f142658df6fed5bdfc24f865aa76125f3b58856c0e27b2', 'comparison': {'bytes': 496, 'raw_equal_bytes': 466, 'relocation_bytes': 32, 'non_relocation_bytes': 464, 'equal_non_relocation_bytes': 464, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [126, 127, 128, 129, 161, 162, 163, 164, 351, 352, 353, 354, 369, 370, 371, 442, 443, 444, 460, 461, 462, 463, 484, 485, 486, 487, 492, 493, 494, 495], 'non_relocation_difference_offsets': []}, 'relocations': [{'offset': 126, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN3rmp6encode15write_array_len17h3a5364d3e32e449aE', 'target': '0x3d50540'}, {'offset': 161, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_malloc', 'target': '0x64df480', 'got_target': '0x6355830'}, {'offset': 351, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN23agy_l1shared_cseq_probe9tree_next17h44c3c748cc8f3b0bE.llvm.10530288273934345455', 'target': '0x37c9b00'}, {'offset': 369, 'width': 4, 'kind': 4, 'addend': 5020, 'symbol': '', 'target': '0x41acd70'}, {'offset': 442, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17ha55d9a9633f3bf31E', 'target': '0x43bd910'}, {'offset': 460, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 484, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x64df4a0', 'got_target': '0x635de30'}, {'offset': 492, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '0x63f0a50'}]}, {'id': 'node115-agy-l1shared-collect-seq-412c4c0', 'label': 'l1-shared: <&mut rmp_serde::encode::Serializer<&mut BufWriter<File>, StructMapConfig> as serde_core::ser::Serializer>::collect_seq for L1Map<NoVoter, ()> (0x412c4c0)', 'component': 'l1-shared', 'dependency': 'vendored-crates', 'start': 68338880, 'end': 68339385, 'size': 505, 'symbol': '_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as$u20$serde_core..ser..Serializer$GT$11collect_seq17h0bb94361ee8e1ee6E', 'source_offset': 2947, 'target_body_sha256': 'c9a1e5abe2738d88e153366a0f5fb6508a0da1f9249d46b270070dacf1087009', 'source_body_sha256': '105ae0d89138d77787410b539bf5fd9e7271f4d28b9bd34c4a77be1973fa7af8', 'comparison': {'bytes': 505, 'raw_equal_bytes': 476, 'relocation_bytes': 32, 'non_relocation_bytes': 473, 'equal_non_relocation_bytes': 473, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [126, 127, 128, 129, 161, 162, 163, 164, 351, 352, 353, 354, 372, 373, 374, 375, 433, 435, 469, 470, 471, 472, 493, 494, 495, 496, 502, 503, 504], 'non_relocation_difference_offsets': []}, 'relocations': [{'offset': 126, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN3rmp6encode15write_array_len17h311c8b76d1b9dc29E', 'target': '0x3d50270'}, {'offset': 161, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_malloc', 'target': '0x64df480', 'got_target': '0x6355830'}, {'offset': 351, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN23agy_l1shared_cseq_probe9tree_next17h44c3c748cc8f3b0bE.llvm.10530288273934345455', 'target': '0x37c9b00'}, {'offset': 372, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_ZN3rmp6encode15write_array_len17h311c8b76d1b9dc29E', 'target': '0x3d50270'}, {'offset': 433, 'width': 4, 'kind': 4, 'addend': 4700, 'symbol': '', 'target': '0x41acea0'}, {'offset': 469, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 'target': '0x64df498', 'got_target': '0x141e264'}, {'offset': 493, 'width': 4, 'kind': 9, 'addend': -4, 'symbol': '_rjem_sdallocx', 'target': '0x64df4a0', 'got_target': '0x635de30'}, {'offset': 501, 'width': 4, 'kind': 4, 'addend': -4, 'symbol': '_Unwind_Resume', 'target': '0x63f0a50'}]}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def check_offline_only():
    """Fast offline verification of committed bodies.bin & records.json against hl-node."""
    node_bytes = TARGET.read_bytes()
    assert sha256_bytes(node_bytes) == TARGET_SHA
    node_secs, _ = parse_elf(node_bytes)
    fde_map = {f["start"]: f["end"] for f in eh_frame_records(node_bytes)[1]}
    rec_doc = json.loads((PACKET / "records.json").read_text())
    assert not records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())), 'records.json exact mismatch'
    bodies = (PACKET / "bodies.bin").read_bytes()
    assert rec_doc["target_sha256"] == TARGET_SHA
    for r in rec_doc["records"]:
        start, end = r["start"], r["end"]
        assert fde_map.get(start) == end
        tb = read_va(node_bytes, node_secs, start, end - start)
        sb = bodies[r["source_offset"]:r["source_offset"] + (end - start)]
        assert sha256_bytes(tb) == r["target_body_sha256"]
        assert sha256_bytes(sb) == r["source_body_sha256"]
        comp = compare(sb, tb, r["relocations"])
        assert comp["relocation_qualified"] is True and len(comp["non_relocation_difference_offsets"]) == 0
        # Negative control: flip first unmasked byte
        masked = {x["offset"] + k for x in r["relocations"] for k in range(x["width"])}
        pos = next(i for i in range(len(sb)) if i not in masked)
        mut = bytearray(sb)
        mut[pos] ^= 1
        assert compare(bytes(mut), tb, r["relocations"])["relocation_qualified"] is False
    return rec_doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild twice and write bodies.bin, records.json, and byte-windows shard")
    ap.add_argument("--self-test", action="store_true", help="Full double-rebuild + Rust unit tests + negative controls")
    ap.add_argument("--offline-only", action="store_true", help="Verify committed bodies.bin & records.json without rebuilding")
    args = ap.parse_args()

    if args.offline_only:
        doc = check_offline_only()
        print(f"OFFLINE CHECK PASS: {len(doc['records'])} windows, {sum(r['size'] for r in doc['records'])} B")
        return

    node_bytes = TARGET.read_bytes()
    assert sha256_bytes(node_bytes) == TARGET_SHA, "target SHA-256 mismatch"
    node_secs, _ = parse_elf(node_bytes)
    node_got = parse_dynsym_relas(node_bytes, node_secs)
    fde_map = {f["start"]: f["end"] for f in eh_frame_records(node_bytes)[1]}

    with tempfile.TemporaryDirectory(prefix="agy_l1shared_b1_") as td:
        b1, r1 = verify_build(node_bytes, node_secs, node_got, fde_map, Path(td) / "run1", run_tests=True)
        b2, r2 = verify_build(node_bytes, node_secs, node_got, fde_map, Path(td) / "run2", run_tests=False)
        assert b1 == b2 and r1 == r2, "non-deterministic rebuild!"

    rec_bytes = (json.dumps(r1, indent=2) + "\n").encode()
    if args.write:
        (PACKET / "bodies.bin").write_bytes(b1)
        (PACKET / "records.json").write_bytes(rec_bytes)
    else:
        assert (PACKET / "bodies.bin").read_bytes() == b1, "bodies.bin drift"
        assert (PACKET / "records.json").read_bytes() == rec_bytes, "records.json drift"

    total_b = sum(r["size"] for r in r1["records"])
    raw_eq = sum(r["comparison"]["raw_equal_bytes"] for r in r1["records"])
    total_rel = sum(len(r["relocations"]) for r in r1["records"])
    print(f"PASS: 2 deterministic builds, {len(r1['records'])} FDEs, {total_b} B total, {raw_eq}/{total_b} raw-equal, {total_rel} relocations, 0 non-relocation diffs, all unit tests & negative controls passed.")


if __name__ == "__main__":
    main()
