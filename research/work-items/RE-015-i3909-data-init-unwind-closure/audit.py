#!/usr/bin/env python3
"""Full-scope Node #115 `constants` data, initialization, GOT, relocation, and unwind closure audit.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CGU_LO = 0x1772F80
CGU_HI = 0x1778AD7
CHAIN_FMT_VA = 0x1778C60
STATIC_CONSUMER_VAS = (0x15474D0, 0x1568D80)
RESIDUAL_THIRD_PARTY_CGU_VAS = {
    0x1775EE0: "serde_json::de::Deserializer<SliceRead>::peek_error (102 B, z_vendor/serde_json)",
    0x1776C20: "serde_json::de::Deserializer<SliceRead>::error (71 B, z_vendor/serde_json)",
}

STATIC_CONFIG_VA = 0x64F06C0
STATIC_CONFIG_SIZE = 88
STATIC_CONFIG_INIT_VA = 0x17785F0
STATIC_CONFIG_GOT_VA = 0x64E0918
FACTOR_TABLE_VA = 0x4671D0
CGU_RELRO_LO = 0x6410CE8
CGU_RELRO_HI = 0x6411450

CHAIN_NAMES = [b"Local", b"Sandbox", b"Testnet", b"Mainnet"]
SPOT_MARK_NAMES = [b"Spot", b"Mark", b"ExternalPerp"]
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
FACTOR_ONE_INDICES = {1, 2, 9, 10, 11, 12, 13, 15, 16, 18, 20, 22, 25, 26, 35, 36, 37, 38}

EXPECTED_CROSS_CGU_VAS = [
    0x14BDE70, 0x14BE010, 0x14BE0B0, 0x14BF120, 0x14C07C0, 0x14C12B0,
    0x22E20D0, 0x2674860, 0x26749F0, 0x2674B80, 0x26909A0, 0x2690B40,
    0x2690CD0, 0x2690D70, 0x3D47CB0, 0x467F2D0, 0x46822E0, 0x4682470,
    0x4682610, 0x46826B0, 0x46DDB50, 0x535BEE0, 0x57C1DE0, 0x57C20A0,
    0x57C2230, 0x57C32D0, 0x57C3470, 0x57C3520, 0x57D1BB0,
]


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def read_uleb128(data: bytes | bytearray, pos: int) -> tuple[int, int]:
    res = shift = 0
    while True:
        b = data[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res, pos
        shift += 7


def decode_lsda_call_sites(img: bytes | bytearray, lsda_off: int, fde_start: int, fde_end: int) -> dict:
    """Decode DWARF .gcc_except_table LSDA header + call-site table."""
    pos = lsda_off
    lpstart_enc = img[pos]
    pos += 1
    require(lpstart_enc == 0xFF, f"unexpected lpstart_enc {lpstart_enc:#x}")
    ttype_enc = img[pos]
    pos += 1
    if ttype_enc != 0xFF:
        ttype_len, pos = read_uleb128(img, pos)
        _ = ttype_len
    cs_enc = img[pos]
    pos += 1
    require(cs_enc == 0x01, f"unexpected call-site encoding {cs_enc:#x} (expected uleb128 0x01)")
    cs_table_len, pos = read_uleb128(img, pos)
    cs_end = pos + cs_table_len
    sites = []
    fde_len = fde_end - fde_start
    while pos < cs_end:
        cs_start, pos = read_uleb128(img, pos)
        cs_len, pos = read_uleb128(img, pos)
        cs_lp, pos = read_uleb128(img, pos)
        cs_action, pos = read_uleb128(img, pos)
        require(0 <= cs_start <= fde_len and cs_start + cs_len <= fde_len,
                f"call site [{cs_start:#x}..{cs_start+cs_len:#x}) outside FDE {fde_start:#x} ({fde_len:#x} B)")
        if cs_lp != 0:
            require(0 < cs_lp < fde_len, f"landing pad {cs_lp:#x} outside FDE {fde_start:#x}")
        sites.append({
            "start_off": cs_start,
            "length": cs_len,
            "landing_pad_off": cs_lp,
            "landing_pad_va": hex(fde_start + cs_lp) if cs_lp else None,
            "action": cs_action,
        })
    require(pos == cs_end, "LSDA call-site table length mismatch")
    return {
        "lpstart_encoding": hex(lpstart_enc),
        "ttype_encoding": hex(ttype_enc),
        "call_site_encoding": hex(cs_enc),
        "call_site_table_bytes": cs_table_len,
        "call_site_count": len(sites),
        "landing_pad_count": sum(1 for s in sites if s["landing_pad_off"] != 0),
        "call_sites": sites,
    }


def run_audit(img: bytes | bytearray, check_target_hash: bool = True) -> dict:
    if check_target_hash:
        actual = sha256_bytes(img)
        require(actual == TARGET_SHA256, f"target SHA-256 mismatch: {actual}")

    secs_list = fde_extents.sections(img)
    secs = {s["name"]: s for s in secs_list}
    text = secs[".text"]
    ro = secs[".rodata"]
    drr = secs[".data.rel.ro"]
    data_sec = secs[".data"]
    bss_sec = secs[".bss"]
    got = secs[".got"]
    get_sec = secs[".gcc_except_table"]
    rela_dyn = secs[".rela.dyn"]

    # Build .rela.dyn R_X86_64_RELATIVE map
    rel_map: dict[int, int] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add

    # Decode .eh_frame CIEs and FDEs
    cies, fdes = fde_extents.eh_frame_records(img, secs_list)
    fdes_sorted = sorted(fdes, key=lambda f: f["start"])
    fde_by_start = {f["start"]: f for f in fdes_sorted}
    fde_starts = [f["start"] for f in fdes_sorted]

    def text_slice(va: int, end: int) -> bytes:
        o = text["offset"] + (va - text["address"])
        return bytes(img[o : o + (end - va)])

    def ro_slice(va: int, n: int) -> bytes:
        o = ro["offset"] + (va - ro["address"])
        return bytes(img[o : o + n])

    def drr_slice(va: int, n: int) -> bytes:
        o = drr["offset"] + (va - drr["address"])
        return bytes(img[o : o + n])

    # 1. Whole global_constants CGU 100% byte partition (0x1772f80..0x1778ad7)
    cgu_fdes = [f for f in fdes_sorted if CGU_LO <= f["start"] < CGU_HI]
    require(len(cgu_fdes) == 40, f"expected 40 CGU FDEs, got {len(cgu_fdes)}")
    require(cgu_fdes[0]["start"] == CGU_LO and cgu_fdes[-1]["end"] == CGU_HI, "CGU bounds mismatch")
    cgu_fde_bytes = 0
    cgu_pad_bytes = 0
    cgu_gaps = []
    for i, f in enumerate(cgu_fdes):
        cgu_fde_bytes += f["end"] - f["start"]
        if i + 1 < len(cgu_fdes):
            g_s, g_e = f["end"], cgu_fdes[i + 1]["start"]
            require(g_e >= g_s, "overlapping CGU FDEs")
            if g_e > g_s:
                gap_bytes = text_slice(g_s, g_e)
                require(all(b == 0xCC for b in gap_bytes), f"non-INT3 gap in CGU at {hex(g_s)}..{hex(g_e)}")
                cgu_pad_bytes += g_e - g_s
                cgu_gaps.append({"start": hex(g_s), "end": hex(g_e), "bytes": g_e - g_s})
    require(cgu_fde_bytes + cgu_pad_bytes == CGU_HI - CGU_LO, "CGU partition sum mismatch")
    for rva in RESIDUAL_THIRD_PARTY_CGU_VAS:
        require(rva in fde_by_start, f"missing residual CGU FDE {hex(rva)}")

    # 2. All 72 constants-scope FDEs: 40 CGU + 1 Chain::fmt + 29 cross-CGU + 2 STATIC_CONFIG consumers
    all_scope_vas = sorted(
        [f["start"] for f in cgu_fdes]
        + [CHAIN_FMT_VA]
        + EXPECTED_CROSS_CGU_VAS
        + list(STATIC_CONSUMER_VAS)
    )
    require(len(all_scope_vas) == 72, f"expected 72 total constants-scope FDEs, got {len(all_scope_vas)}")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    fde_records = []
    lsda_verified = 0
    total_call_sites = 0
    total_landing_pads = 0
    jump_tables = []

    for va in all_scope_vas:
        f = fde_by_start[va]
        s, e = f["start"], f["end"]
        body = text_slice(s, e)
        insns = list(md.disasm(body, s))
        insn_addrs = {ins.address for ins in insns}
        require(s in insn_addrs, f"FDE start {hex(s)} failed disasm")

        lsda_info = None
        if f["lsda"] is not None:
            lva = f["lsda"]
            require(get_sec["address"] <= lva < get_sec["address"] + get_sec["size"], f"LSDA {hex(lva)} outside .gcc_except_table")
            loff = get_sec["offset"] + (lva - get_sec["address"])
            lsda_info = decode_lsda_call_sites(img, loff, s, e)
            for cs in lsda_info["call_sites"]:
                if cs["landing_pad_off"] != 0:
                    lp_va = s + cs["landing_pad_off"]
                    require(lp_va in insn_addrs, f"LSDA landing pad {hex(lp_va)} not an instruction boundary in {hex(s)}")
            lsda_verified += 1
            total_call_sites += lsda_info["call_site_count"]
            total_landing_pads += lsda_info["landing_pad_count"]

        # Detect PIC jump tables referenced inside this FDE (lea reg, [rip + disp]; movsxd ..., [reg + idx*4]; add; jmp)
        for idx in range(len(insns) - 3):
            i0, i1, i2, i3 = insns[idx], insns[idx + 1], insns[idx + 2], insns[idx + 3]
            if (
                i0.mnemonic == "lea"
                and "[rip" in i0.op_str
                and i1.mnemonic == "movsxd"
                and "*4]" in i1.op_str
                and i2.mnemonic == "add"
                and i3.mnemonic == "jmp"
            ):
                # Extract RIP-relative target from i0 raw bytes (last 4 bytes are int32 disp)
                disp = struct.unpack_from("<i", i0.bytes, len(i0.bytes) - 4)[0]
                jt_va = i0.address + len(i0.bytes) + disp
                require(ro["address"] <= jt_va < ro["address"] + ro["size"], f"jump table {hex(jt_va)} outside .rodata")
                # Determine contiguous valid table length where every entry lands on an instruction boundary inside [s, e)
                entries = []
                off = ro["offset"] + (jt_va - ro["address"])
                while off + 4 <= ro["offset"] + ro["size"]:
                    rel32 = struct.unpack_from("<i", img, off)[0]
                    tgt = jt_va + rel32
                    if tgt in insn_addrs:
                        entries.append(tgt)
                        off += 4
                    else:
                        break
                require(len(entries) >= 2, f"jump table at {hex(jt_va)} for {hex(s)} has <2 valid entries")
                jt_bytes = ro_slice(jt_va, 4 * len(entries))
                jump_tables.append({
                    "owner_fde": hex(s),
                    "table_va": hex(jt_va),
                    "entries": len(entries),
                    "bytes": len(jt_bytes),
                    "sha256": sha256_bytes(jt_bytes),
                    "unique_targets": len(set(entries)),
                })

        cie = cies[f["cie"]]
        role = (
            "residual_third_party_cgu" if s in RESIDUAL_THIRD_PARTY_CGU_VAS else
            "cgu_fde" if CGU_LO <= s < CGU_HI else
            "chain_fmt" if s == CHAIN_FMT_VA else
            "static_config_consumer" if s in STATIC_CONSUMER_VAS else
            "cross_cgu_codec"
        )
        fde_records.append({
            "start": hex(s),
            "end": hex(e),
            "length": e - s,
            "role": role,
            "fde_va": hex(f["fde"]),
            "cie_va": hex(f["cie"]),
            "personality_slot": hex(cie["personality_slot"]) if cie.get("personality_slot") else None,
            "lsda_va": hex(f["lsda"]) if f["lsda"] else None,
            "lsda": lsda_info,
            "body_sha256": sha256_bytes(body),
        })

    # 3. Verify .rodata 79-entry f64 scheduled-factor table at 0x4671d0 (632 B)
    expected_factors = b"".join(
        struct.pack("<d", 1.0 if i in FACTOR_ONE_INDICES else 5.0) for i in range(79)
    )
    actual_factors = ro_slice(FACTOR_TABLE_VA, 79 * 8)
    require(actual_factors == expected_factors, "79-entry f64 scheduled-factor table mismatch at 0x4671d0")

    # 4. Verify 100.00% byte partition of global_constants CGU .data.rel.ro block [0x6410ce8..0x6411450)
    cgu_relro_len = CGU_RELRO_HI - CGU_RELRO_LO
    require(cgu_relro_len == 1896, f"unexpected CGU relro size {cgu_relro_len}")
    relro_segments = []

    def check_str_table(table_va: int, expected_names: list[bytes]) -> dict:
        n = len(expected_names)
        for i, exp in enumerate(expected_names):
            slot_va = table_va + 16 * i
            ptr = rel_map.get(slot_va)
            require(ptr is not None, f"missing .rela.dyn R_X86_64_RELATIVE at {hex(slot_va)}")
            slen = struct.unpack_from("<Q", drr_slice(slot_va + 8, 8))[0]
            require(slen == len(exp), f"string len mismatch at {hex(slot_va)}: {slen} != {len(exp)}")
            actual_s = ro_slice(ptr, slen)
            require(actual_s == exp, f"string mismatch at {hex(slot_va)}: {actual_s!r} != {exp!r}")
        return {
            "va": hex(table_va),
            "end": hex(table_va + 16 * n),
            "entries": n,
            "bytes": 16 * n,
            "first_str_va": hex(rel_map[table_va]),
            "raw_sha256": sha256_bytes(drr_slice(table_va, 16 * n)),
        }

    def check_location(loc_va: int, expected_substr: str, expected_line: int, expected_col: int) -> dict:
        ptr = rel_map.get(loc_va)
        require(ptr is not None, f"missing Location reloc at {hex(loc_va)}")
        slen, line, col = struct.unpack_from("<QII", drr_slice(loc_va + 8, 16))
        path_s = ro_slice(ptr, slen).decode("utf-8")
        require(expected_substr in path_s and line == expected_line and col == expected_col,
                f"Location mismatch at {hex(loc_va)}: {path_s}:{line}:{col}")
        return {"va": hex(loc_va), "end": hex(loc_va + 24), "bytes": 24, "file": path_s, "line": line, "col": col}

    def check_vtable(vt_va: int, expected_drop: int | None, expected_size: int, expected_align: int, expected_methods: list[int]) -> dict:
        drop_rel = rel_map.get(vt_va)
        require(drop_rel == expected_drop, f"vtable {hex(vt_va)} drop mismatch: {drop_rel} != {expected_drop}")
        sz, al = struct.unpack_from("<QQ", drr_slice(vt_va + 8, 16))
        require(sz == expected_size and al == expected_align, f"vtable {hex(vt_va)} size/align mismatch")
        for idx, em in enumerate(expected_methods):
            mrel = rel_map.get(vt_va + 24 + 8 * idx)
            require(mrel == em, f"vtable {hex(vt_va)} method[{idx}] mismatch: {mrel} != {hex(em)}")
        nbytes = 24 + 8 * len(expected_methods)
        return {
            "va": hex(vt_va),
            "end": hex(vt_va + nbytes),
            "bytes": nbytes,
            "drop": hex(expected_drop) if expected_drop else None,
            "size": sz,
            "align": al,
            "methods": [hex(m) for m in expected_methods],
        }

    # Exact contiguous partition of [0x6410ce8..0x6411450)
    cgu_aws_table = check_str_table(0x6410CE8, AWS_NAMES)
    relro_segments.append({"kind": "aws_name_str_table", **cgu_aws_table})
    cgu_locs = [
        check_location(0x64111D8, "global_constants/src/aws_name.rs", 295, 44),
        check_location(0x64111F0, "global_constants/src/aws_name.rs", 295, 68),
        check_location(0x6411208, "global_constants/src/aws_name.rs", 213, 29),
    ]
    for loc in cgu_locs:
        relro_segments.append({"kind": "first_party_location", **loc})
    vt1 = check_vtable(0x6411220, None, 8, 8, [0x1774C80, 0x1774BF0])
    relro_segments.append({"kind": "vtable_lazylock_static_config", **vt1})
    once_locs = [
        check_location(0x6411248, "library/std/src/sync/once.rs", 219, 20),
        check_location(0x6411260, "library/std/src/sync/once.rs", 219, 49),
    ]
    for loc in once_locs:
        relro_segments.append({"kind": "std_location", **loc})
    vt2 = check_vtable(0x6411278, None, 0, 1, [0x1774E40])
    vt3 = check_vtable(0x6411298, 0x1774CF0, 8, 8, [0x5CA5610])
    relro_segments.append({"kind": "vtable_cgu", **vt2})
    relro_segments.append({"kind": "vtable_cgu", **vt3})
    vendor_loc_specs_1 = [
        (0x64112B8, "z_vendor/serde_json/src/read.rs", 570, 9),
        (0x64112D0, "z_vendor/serde_json/src/de.rs", 1882, 17),
        (0x64112E8, "z_vendor/serde_json/src/de.rs", 1186, 34),
        (0x6411300, "z_vendor/serde_json/src/de.rs", 1176, 38),
        (0x6411318, "z_vendor/serde_json/src/de.rs", 548, 27),
        (0x6411330, "z_vendor/serde_json/src/de.rs", 549, 13),
        (0x6411348, "z_vendor/serde_json/src/de.rs", 497, 43),
        (0x6411360, "z_vendor/serde_json/src/de.rs", 611, 19),
        (0x6411378, "z_vendor/serde_json/src/read.rs", 570, 9),
    ]
    for lva, sub, ln, cl in vendor_loc_specs_1:
        relro_segments.append({"kind": "vendor_serde_json_location", **check_location(lva, sub, ln, cl)})
    vt4 = check_vtable(0x6411390, None, 0, 1, [0x1774C60])
    vt5 = check_vtable(0x64113B0, None, 0, 1, [0x17785B0])
    relro_segments.append({"kind": "vtable_cgu", **vt4})
    relro_segments.append({"kind": "vtable_cgu", **vt5})
    vendor_loc_specs_2 = [
        (0x64113D0, "z_vendor/serde_json/src/de.rs", 1838, 17),
        (0x64113E8, "z_vendor/serde_json/src/de.rs", 1849, 17),
    ]
    for lva, sub, ln, cl in vendor_loc_specs_2:
        relro_segments.append({"kind": "vendor_serde_json_location", **check_location(lva, sub, ln, cl)})
    vt6 = check_vtable(0x6411400, None, 0, 1, [0x17785D0])
    relro_segments.append({"kind": "vtable_cgu", **vt6})
    fp_sc_locs = [
        check_location(0x6411420, "global_constants/src/static_config.rs", 61, 17),
        check_location(0x6411438, "global_constants/src/static_config.rs", 24, 9),
    ]
    for loc in fp_sc_locs:
        relro_segments.append({"kind": "first_party_location", **loc})

    # Verify exact contiguous 1,896/1,896 B coverage with 0 gaps and 0 overlaps
    cursor = CGU_RELRO_LO
    for seg in relro_segments:
        sv = int(seg["va"], 16)
        ev = int(seg["end"], 16)
        require(sv == cursor, f"CGU .data.rel.ro gap/overlap at {hex(sv)} != {hex(cursor)}")
        cursor = ev
    require(cursor == CGU_RELRO_HI, f"CGU .data.rel.ro end mismatch: {hex(cursor)} != {hex(CGU_RELRO_HI)}")

    # Cross-CGU .data.rel.ro (&str) variant tables
    cross_relro_tables = {
        "aws_name_tables": [check_str_table(0x63F8788, AWS_NAMES), cgu_aws_table],
        "chain_name_tables": [
            check_str_table(va, CHAIN_NAMES) for va in (0x63F8748, 0x6437328, 0x64915A8, 0x64B0908)
        ],
        "spot_mark_kind_tables": [
            check_str_table(va, SPOT_MARK_NAMES) for va in (0x642D150, 0x6479BE0, 0x64A7C68)
        ],
    }

    # 5. .data / .bss / .got static initialization vs runtime state separation
    require(data_sec["address"] <= STATIC_CONFIG_VA and STATIC_CONFIG_VA + STATIC_CONFIG_SIZE <= data_sec["address"] + data_sec["size"],
            "STATIC_CONFIG outside .data")
    sc_off = data_sec["offset"] + (STATIC_CONFIG_VA - data_sec["address"])
    sc_raw = bytes(img[sc_off : sc_off + STATIC_CONFIG_SIZE])
    expected_sc_raw = (b"\x00" * 80) + struct.pack("<I", 3) + (b"\x00" * 4)
    require(sc_raw == expected_sc_raw, f"STATIC_CONFIG raw .data bytes mismatch: {sc_raw.hex()}")
    sc_rels = {
        off: rel_map[STATIC_CONFIG_VA + off]
        for off in range(0, STATIC_CONFIG_SIZE, 8)
        if (STATIC_CONFIG_VA + off) in rel_map
    }
    require(sc_rels == {0: STATIC_CONFIG_INIT_VA}, f"STATIC_CONFIG .rela.dyn mismatch: {sc_rels}")

    # Verify all .got slots targeting CGU, Chain::fmt, or STATIC_CONFIG
    got_entries = []
    for r_off, r_add in sorted(rel_map.items()):
        if got["address"] <= r_off < got["address"] + got["size"]:
            if (CGU_LO <= r_add <= CGU_HI) or r_add == CHAIN_FMT_VA or r_add == STATIC_CONFIG_VA:
                got_entries.append({"got_va": hex(r_off), "target_va": hex(r_add)})
    require(len(got_entries) == 9, f"expected 9 constants .got slots, got {len(got_entries)}")
    require(any(g["got_va"] == hex(STATIC_CONFIG_GOT_VA) and g["target_va"] == hex(STATIC_CONFIG_VA) for g in got_entries),
            "missing STATIC_CONFIG .got slot")

    # 6. Exhaustive .text xref scan for STATIC_CONFIG@GOT and 0x4671d0 factor table
    tb = img[text["offset"] : text["offset"] + text["size"]]
    tva = text["address"]
    sc_xref_fdes = set()
    ft_xref_fdes = set()
    for off in range(0, len(tb) - 7):
        b0, b1 = tb[off], tb[off + 1]
        if b0 in (0x48, 0x4C) and b1 in (0x8B, 0x8D) and (tb[off + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", tb, off + 3)[0]
            dst = tva + off + 7 + disp
            if dst == STATIC_CONFIG_GOT_VA or dst == FACTOR_TABLE_VA:
                pc = tva + off
                idx = bisect.bisect_right(fde_starts, pc) - 1
                owner = fdes_sorted[idx]["start"] if idx >= 0 and fdes_sorted[idx]["start"] <= pc < fdes_sorted[idx]["end"] else None
                if dst == STATIC_CONFIG_GOT_VA:
                    sc_xref_fdes.add(owner)
                else:
                    ft_xref_fdes.add(owner)
    require(ft_xref_fdes == {0x15474D0}, f"expected unique 0x4671d0 caller 0x15474d0, got {[hex(x) for x in ft_xref_fdes]}")
    require(len(sc_xref_fdes) == 188, f"expected 188 STATIC_CONFIG@GOT caller FDEs, got {len(sc_xref_fdes)}")

    return {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3909,
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "summary": {
            "cgu_range": f"{hex(CGU_LO)}..{hex(CGU_HI)}",
            "cgu_span_bytes": CGU_HI - CGU_LO,
            "cgu_fde_count": len(cgu_fdes),
            "cgu_fde_bytes": cgu_fde_bytes,
            "cgu_int3_padding_gaps": len(cgu_gaps),
            "cgu_int3_padding_bytes": cgu_pad_bytes,
            "cgu_unaccounted_bytes": (CGU_HI - CGU_LO) - cgu_fde_bytes - cgu_pad_bytes,
            "cgu_residual_third_party_fdes": len(RESIDUAL_THIRD_PARTY_CGU_VAS),
            "cgu_residual_third_party_bytes": sum(fde_by_start[v]["end"] - v for v in RESIDUAL_THIRD_PARTY_CGU_VAS),
            "total_constants_scope_fdes": len(fde_records),
            "total_constants_scope_fde_bytes": sum(r["length"] for r in fde_records),
            "lsdas_verified": lsda_verified,
            "lsda_call_sites_verified": total_call_sites,
            "lsda_landing_pads_verified": total_landing_pads,
            "pic_jump_tables_verified": len(jump_tables),
            "cgu_relro_range": f"{hex(CGU_RELRO_LO)}..{hex(CGU_RELRO_HI)}",
            "cgu_relro_bytes_accounted": cursor - CGU_RELRO_LO,
            "cgu_relro_unaccounted_bytes": 0,
            "cgu_relro_segments": len(relro_segments),
            "cgu_vtables_verified": 6,
            "cgu_first_party_locations_verified": 5,
            "cross_cgu_relro_str_tables_verified": 9,
            "got_slots_verified": len(got_entries),
            "static_config_data_bytes": STATIC_CONFIG_SIZE,
            "static_config_bss_bytes": 0,
            "static_config_got_caller_fdes": len(sc_xref_fdes),
            "factor_table_rodata_bytes": len(actual_factors),
            "factor_table_caller_fdes": len(ft_xref_fdes),
        },
        "rodata_factor_table": {
            "va": hex(FACTOR_TABLE_VA),
            "entries": 79,
            "bytes": len(actual_factors),
            "ones_indices": sorted(FACTOR_ONE_INDICES),
            "sha256": sha256_bytes(actual_factors),
        },
        "static_config_init": {
            "va": hex(STATIC_CONFIG_VA),
            "section": ".data",
            "bytes": STATIC_CONFIG_SIZE,
            "raw_hex": sc_raw.hex(),
            "sha256": sha256_bytes(sc_raw),
            "rela_dyn": {f"+0x{k:02x}": hex(v) for k, v in sc_rels.items()},
            "once_initial_state": 3,
            "bss_section_va": hex(bss_sec["address"]),
            "runtime_state_note": "File-backed .data holds LazyLock<StaticConfig> fn ptr 0x17785f0 at +0x00 and Once::INCOMPLETE (3) at +0x50; at runtime StaticConfig::load allocates heap Strings (home_dir +0x00, cham_dir +0x18, code_dir +0x30), stores AwsName u8 at +0x48, and transitions Once state 3 -> 0.",
        },
        "got_slots": got_entries,
        "cgu_relro_partition": relro_segments,
        "cross_cgu_relro_tables": cross_relro_tables,
        "pic_jump_tables": jump_tables,
        "cgu_padding_gaps": cgu_gaps,
        "residual_third_party_cgu_fdes": [
            {"va": hex(va), "length": fde_by_start[va]["end"] - va, "note": note}
            for va, note in sorted(RESIDUAL_THIRD_PARTY_CGU_VAS.items())
        ],
        "fdes": fde_records,
    }


def run_negative_controls(img: bytes) -> dict:
    secs = {s["name"]: s for s in fde_extents.sections(img)}
    controls = [
        ("rodata_factor_table_bitflip", secs[".rodata"]["offset"] + (FACTOR_TABLE_VA - secs[".rodata"]["address"])),
        ("relro_aws_table_len_bitflip", secs[".data.rel.ro"]["offset"] + (0x6410CE8 + 8 - secs[".data.rel.ro"]["address"])),
        ("data_static_config_state_bitflip", secs[".data"]["offset"] + (STATIC_CONFIG_VA + 0x50 - secs[".data"]["address"])),
        ("rodata_chain_fmt_jump_table_corrupt", secs[".rodata"]["offset"] + (0x4820F4 - secs[".rodata"]["address"])),
        ("lsda_call_site_landing_pad_corrupt", secs[".gcc_except_table"]["offset"] + (0x19E9DC + 10 - secs[".gcc_except_table"]["address"])),
        ("cgu_int3_padding_corrupt", secs[".text"]["offset"] + (0x1773069 - secs[".text"]["address"])),
    ]
    rejected = 0
    details = []
    for name, off in controls:
        mut = bytearray(img)
        mut[off] ^= 0x01
        failed = False
        err = ""
        try:
            run_audit(mut, check_target_hash=False)
        except Exception as exc:
            failed = True
            err = str(exc)
        require(failed, f"negative control {name} unexpectedly passed")
        rejected += 1
        details.append({"control": name, "file_offset": hex(off), "rejected": True, "error": err[:120]})
    return {"controls_run": len(controls), "controls_rejected": rejected, "details": details}


def main() -> None:
    ap = argparse.ArgumentParser(description="Node #115 constants data/init/unwind closure audit")
    ap.add_argument("--write", action="store_true", help="Write records.json")
    ap.add_argument("--self-test", action="store_true", help="Verify committed records.json and run 6 corruption controls")
    args = ap.parse_args()

    img = (ROOT / TARGET_REL).read_bytes()
    doc = run_audit(img, check_target_hash=True)
    out_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (HERE / "records.json").write_bytes(out_bytes)

    if args.self_test:
        committed = (HERE / "records.json").read_bytes()
        require(committed == out_bytes, "committed records.json differs from live derivation")
        neg = run_negative_controls(img)
        print(json.dumps({"summary": doc["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
        return

    print(json.dumps(doc["summary"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
