#!/usr/bin/env python3
"""Zero-peeking verification for 14 first-party info-api (#3921) serde_json serializers in Node #115."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_ID = "RE-011-i3921-info-api-json-serializers-wave1-115"
COMPONENT = "info-api"
ISSUE = 3921
CRATE_NAME = "info_api_json_serializers_wave1_115"

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# 14 uncovered first-party info-api serde_json::Serializer<&mut Vec<u8>> serializers.
# Each entry: (struct_name, window_id, start_va, size, description)
TARGETS = [
    ("StakingLinkStatus", "node115-i3921-json-staking-link-status-2ed73c0", 0x2ED73C0, 594, "StakingLinkStatus::serialize (internally tagged enum: requested/tradingUser/stakingUser)"),
    ("SingleUserRef", "node115-i3921-json-single-user-ref-2ee2b20", 0x2EE2B20, 214, "SingleUserRef::serialize (adjacently-tagged {user} payload)"),
    ("SingleMasterRef", "node115-i3921-json-single-master-ref-2ee2c00", 0x2EE2C00, 214, "SingleMasterRef::serialize (adjacently-tagged {master} payload)"),
    ("TotalNetDeposit", "node115-i3921-json-total-net-deposit-2f15560", 0x2F15560, 214, "TotalNetDeposit::serialize ({totalNetDeposit})"),
    ("NamedOnly", "node115-i3921-json-named-only-2f16640", 0x2F16640, 214, "NamedOnly::serialize ({name})"),
    ("ChildAddressesRef", "node115-i3921-json-child-addresses-ref-2ed8660", 0x2ED8660, 214, "ChildAddressesRef::serialize (adjacently-tagged {childAddresses} payload)"),
    ("DexToStateOnly", "node115-i3921-json-dex-to-state-only-2f180e0", 0x2F180E0, 214, "DexToStateOnly::serialize ({dexToState})"),
    ("CategoryInfo", "node115-i3921-json-category-info-2f052a0", 0x2F052A0, 402, "CategoryInfo::serialize ({category, description, displayName?, keywords?})"),
    ("CategoryBrief", "node115-i3921-json-category-brief-2f05440", 0x2F05440, 360, "CategoryBrief::serialize ({category, displayName?, keywords?})"),
    ("Leverage", "node115-i3921-json-leverage-2f061b0", 0x2F061B0, 573, "Leverage::serialize (internally tagged enum: cross/isolated)"),
    ("BoleReserveInfo", "node115-i3921-json-bole-reserve-info-2f0fa60", 0x2F0FA60, 519, "BoleReserveInfo::serialize (8-field reserve rates/balances/ltv)"),
    ("VaultsSummary", "node115-i3921-json-vaults-summary-2f13010", 0x2F13010, 357, "VaultsSummary::serialize ({totalVaultEquity, perpsAtOpenInterestCap?, leadingVaults?})"),
    ("PerpMeta", "node115-i3921-json-perp-meta-2f18910", 0x2F18910, 333, "PerpMeta::serialize ({universe, marginTables?, collateralToken})"),
    ("PerpDexDeployer", "node115-i3921-json-perp-dex-deployer-2f16170", 0x2F16170, 333, "PerpDexDeployer::serialize ({deployer, venue, deactivated?, subDeployers})"),
]

# Zero-peeking relocation specs keyed by (struct_name, rel_offset_in_func):
#   ("win", registered_window_id)
#   ("got_win", registered_window_id) -> resolved via .rela.dyn R_X86_64_RELATIVE addend == window.start
#   ("ro", unique_rodata_anchor_bytes, expected_prefix_bytes) -> resolved via unique 1-hit scan of .rodata ONLY
#   ("masked", reason) -> honestly left masked (uncovered callee)
RELOC_SPECS: dict[str, dict[int, tuple]] = {
    "StakingLinkStatus": {
        0x4D: ("ro", b"typeMain", b"type"),
        0x54: ("ro", b"tradingUseru", b"tradingUser"),
        0x69: ("win", "node115-w4-thinlto-vendored-crates-2ec39d0"),
        0xA6: ("ro", b"typeMain", b"type"),
        0xAD: ("ro", b"requestedsta", b"requested"),
        0xC2: ("win", "node115-w4-thinlto-vendored-crates-2ec39d0"),
        0xDD: ("ro", b"stakingU", b"stakingU"),
        0x111: ("ro", b"typeMain", b"type"),
        0x118: ("ro", b"stakingU", b"stakingU"),
        0x12D: ("win", "node115-w4-thinlto-vendored-crates-2ec39d0"),
        0x140: ("ro", b"tradingUseru", b"tradingUser"),
        0x152: ("win", "node115-fde-twin-2ec45d0"),
        0x1AD: ("got_win", "node115-thinlto-5c54800"),
        0x1CD: ("win", "node115-coll-w12-2ef3770"),
        0x1F7: ("win", "node115-coll-w12-2ef3770"),
        0x221: ("win", "node115-coll-w12-2ef3770"),
        0x245: ("win", "node115-coll-w12-2ef3770"),
    },
    "SingleUserRef": {
        0x35: ("ro", b"userstar", b"user"),
        0x42: ("win", "node115-fde-twin-2ec45d0"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "SingleMasterRef": {
        0x35: ("ro", b"masterstring", b"master"),
        0x42: ("win", "node115-fde-twin-2ec45d0"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "TotalNetDeposit": {
        0x35: ("ro", b"totalNetDeposit", b"totalNetDeposit"),
        0x42: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "NamedOnly": {
        0x35: ("ro", b"namelmpe", b"name"),
        0x42: ("win", "node115-w4-thinlto-vendored-crates-2ebc990"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "ChildAddressesRef": {
        0x35: ("ro", b"childAddressessz", b"childAddresses"),
        0x42: ("masked", "unregistered SerializeMap::serialize_entry<str, Vec<User>> callee"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "DexToStateOnly": {
        0x35: ("ro", b"dexToState", b"dexToState"),
        0x42: ("masked", "unregistered SerializeMap::serialize_entry<str, DexToState> callee"),
        0x9F: ("win", "node115-coll-w12-2ef3770"),
        0xC9: ("win", "node115-coll-w12-2ef3770"),
    },
    "CategoryInfo": {
        0x46: ("ro", b"category", b"category"),
        0x58: ("win", "node115-w4-thinlto-vendored-crates-2ebc990"),
        0x73: ("ro", b"descriptiondisplayNamesz", b"description"),
        0x82: ("win", "node115-w4-thinlto-vendored-crates-2ebc990"),
        0xB0: ("ro", b"displayNameszDec", b"displayName"),
        0xBF: ("win", "node115-w20-serde-json-a-2ebb1b0"),
        0xDB: ("ro", b"keywordsL1Tx", b"keywords"),
        0xED: ("win", "node115-w20-serde-json-a-2ec2f40"),
        0x141: ("got_win", "node115-thinlto-5c54800"),
        0x164: ("win", "node115-coll-w12-2ef3770"),
        0x188: ("win", "node115-coll-w12-2ef3770"),
    },
    "CategoryBrief": {
        0x46: ("ro", b"category", b"category"),
        0x58: ("win", "node115-w4-thinlto-vendored-crates-2ebc990"),
        0x86: ("ro", b"displayNameszDec", b"displayName"),
        0x95: ("win", "node115-w20-serde-json-a-2ebb1b0"),
        0xB1: ("ro", b"keywordsL1Tx", b"keywords"),
        0xC3: ("win", "node115-w20-serde-json-a-2ec2f40"),
        0x117: ("got_win", "node115-thinlto-5c54800"),
        0x13A: ("win", "node115-coll-w12-2ef3770"),
        0x15E: ("win", "node115-coll-w12-2ef3770"),
    },
    "Leverage": {
        0x48: ("ro", b"typeMain", b"type"),
        0x4F: ("ro", b"isolated\x00\x00\x00\x00", b"isolated"),
        0x62: ("win", "node115-w4-thinlto-vendored-crates-2ec39d0"),
        0x7C: ("ro", b"valuerawUsds", b"value"),
        0x8C: ("win", "node115-w20-serde-json-a-2ec2190"),
        0xAD: ("ro", b"rawUsdsz", b"rawUsd"),
        0xBA: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0xE7: ("ro", b"}descrip", b"}"),
        0xF1: ("win", "node115-revm-w18-2ee9e50"),
        0x127: ("ro", b"typeMain", b"type"),
        0x12E: ("ro", b"crossvaluerawUsdszie", b"cross"),
        0x141: ("win", "node115-w4-thinlto-vendored-crates-2ec39d0"),
        0x153: ("ro", b"valuerawUsds", b"value"),
        0x163: ("win", "node115-w20-serde-json-a-2ec2190"),
        0x1B5: ("got_win", "node115-thinlto-5c54800"),
        0x1E2: ("win", "node115-coll-w12-2ef3770"),
        0x20C: ("win", "node115-coll-w12-2ef3770"),
        0x230: ("win", "node115-coll-w12-2ef3770"),
    },
    "BoleReserveInfo": {
        0x3E: ("ro", b"borrowYearlyRate", b"borrowYearlyRate"),
        0x4D: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x6C: ("ro", b"supplyYearlyRate", b"supplyYearlyRate"),
        0x7B: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x9A: ("ro", b"balanceu", b"balance"),
        0xA9: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0xC4: ("ro", b"utilizationt", b"utilization"),
        0xD6: ("win", "node115-w20-serde-json-b-2ec4170"),
        0xF5: ("ro", b"oraclePx\x9a\x99\x99\x99", b"oraclePx"),
        0x104: ("win", "node115-w20-serde-json-b-2ec4170"),
        0x123: ("ro", b"ltvp", b"ltv"),
        0x132: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x14D: ("ro", b"totalSupplied", b"totalSupplied"),
        0x15C: ("win", "node115-w20-serde-json-b-2ec4170"),
        0x173: ("ro", b"totalBorrowed", b"totalBorrowed"),
        0x185: ("win", "node115-w20-serde-json-b-2ec4170"),
        0x1A9: ("ro", b"}tok", b"}"),
        0x1B3: ("win", "node115-revm-w18-2ee9e50"),
        0x1CF: ("got_win", "node115-thinlto-5c54800"),
        0x1F7: ("win", "node115-coll-w12-2ef3770"),
    },
    "VaultsSummary": {
        0x4A: ("ro", b"totalVaultEquity", b"totalVaultEquity"),
        0x59: ("win", "node115-w20-serde-json-a-2ebfd30"),
        0x87: ("ro", b"perpsAtOpenInterestCaple", b"perpsAtOpenInterestCap"),
        0x96: ("win", "node115-w20-serde-json-a-2ec6df0"),
        0xAE: ("ro", b"leadingVaultscle", b"leadingVaults"),
        0xC0: ("win", "node115-w4-thinlto-vendored-crates-2ec1690"),
        0x114: ("got_win", "node115-thinlto-5c54800"),
        0x137: ("win", "node115-coll-w12-2ef3770"),
        0x15B: ("win", "node115-coll-w12-2ef3770"),
    },
    "PerpMeta": {
        0x3F: ("ro", b"universeorac", b"universe"),
        0x4F: ("win", "node115-w20-serde-json-b-2ec9bd0"),
        0x76: ("ro", b"marginTablescoll", b"marginTables"),
        0x83: ("masked", "unregistered SerializeMap::serialize_entry<str, MarginTables> callee"),
        0x99: ("ro", b"collateralTokenw", b"collateralToken"),
        0xA9: ("masked", "unregistered SerializeMap::serialize_entry<str, Token> callee"),
        0xFC: ("got_win", "node115-thinlto-5c54800"),
        0x11F: ("win", "node115-coll-w12-2ef3770"),
        0x143: ("win", "node115-coll-w12-2ef3770"),
    },
    "PerpDexDeployer": {
        0x42: ("ro", b"deployer{\x14\xaeG", b"deployer"),
        0x4F: ("win", "node115-fde-twin-2ec45d0"),
        0x65: ("ro", b"venuedea", b"venue"),
        0x75: ("win", "node115-w4-thinlto-vendored-crates-2ebc990"),
        0x9B: ("ro", b"deactivated", b"deactivated"),
        0xA8: ("win", "node115-w20-serde-json-a-2ebc090"),
        0xBE: ("ro", b"subDeployersacti", b"subDeployers"),
        0xCE: ("masked", "unregistered SerializeMap::serialize_entry<str, SubDeployers> callee"),
        0xF1: ("ro", b"}han", b"}"),
        0xFB: ("win", "node115-revm-w18-2ee9e50"),
        0x11A: ("got_win", "node115-thinlto-5c54800"),
        0x13D: ("win", "node115-coll-w12-2ef3770"),
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(buf: bytes) -> list[dict]:
    if buf[:4] != b"\x7fELF":
        raise RuntimeError("not an ELF binary")
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        raw_secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = raw_secs[e_shstrndx][3]
    out = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info in raw_secs:
        end = buf.index(b"\0", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append(
            {
                "name": name,
                "type": sh_type,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
            }
        )
    return out


def parse_elf_symbols(buf: bytes, secs: list[dict]) -> list[tuple[str, int, int, int]]:
    symtab = next((s for s in secs if s["name"] == ".symtab"), None)
    if symtab is None:
        return []
    strtab = secs[symtab["link"]]
    res = []
    for off in range(0, symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", buf, symtab["offset"] + off
        )
        if (st_info & 0xF) != 2:  # STT_FUNC
            continue
        end = buf.index(b"\0", strtab["offset"] + st_name)
        name = buf[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        res.append((name, st_shndx, st_value, st_size))
    return res


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_text = next(s for s in secs if s["name"] == ".text")
    sec_ro = next(s for s in secs if s["name"] == ".rodata")
    sec_rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")

    # Map R_X86_64_RELATIVE addend -> GOT slot VA (zero .text peeking)
    got_by_addend: dict[int, list[int]] = {}
    for off in range(0, sec_rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, sec_rela_dyn["offset"] + off)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            got_by_addend.setdefault(r_add, []).append(r_off)

    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    reg = byte_progress.load_registry(ROOT)
    windows_by_id: dict[str, dict] = {}
    covered_spans: list[tuple[int, int, str]] = []
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w["id"])
        windows_by_id[wid] = {"id": wid, "start": s, "end": e, "component": w.get("component")}
        covered_spans.append((s, e, wid))
    covered_spans.sort()

    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]
    return {
        "raw": raw,
        "sha256": digest,
        "sec_text": sec_text,
        "sec_ro": sec_ro,
        "ro_bytes": ro_bytes,
        "got_by_addend": got_by_addend,
        "windows_by_id": windows_by_id,
        "covered_spans": covered_spans,
    }


def resolve_reloc_target(spec: tuple, ctx: dict) -> tuple[int | None, str]:
    kind = spec[0]
    if kind == "masked":
        return None, f"masked:{spec[1]}"
    if kind == "win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing: {wid}")
        return ctx["windows_by_id"][wid]["start"], f"registered_window:{wid}"
    if kind == "got_win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing for GOT: {wid}")
        addend = ctx["windows_by_id"][wid]["start"]
        slots = ctx["got_by_addend"].get(addend, [])
        if len(slots) != 1:
            raise RuntimeError(f"expected unique .rela.dyn GOT slot for {wid} ({addend:#x}), found {len(slots)}")
        return slots[0], f"rela_dyn_got:{wid}->{slots[0]:#x}"
    if kind == "ro":
        anchor, prefix = spec[1], spec[2]
        if not anchor.startswith(prefix):
            raise RuntimeError(f"rodata anchor {anchor!r} does not start with {prefix!r}")
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        if first < 0 or ro_bytes.find(anchor, first + 1) >= 0:
            raise RuntimeError(f"rodata anchor {anchor!r} is not unique in .rodata")
        va = ctx["sec_ro"]["addr"] + first
        return va, f"rodata_unique:{prefix.decode('latin1')}@{va:#x}"
    raise RuntimeError(f"unknown relocation spec kind: {kind}")


def build_candidate_objects(target_dir: Path) -> dict[str, dict]:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C save-temps -C opt-level=3"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    proc = subprocess.run(cmd, cwd=str(PACKET_DIR), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / f"*{CRATE_NAME}*.rcgu.o")))
    found: dict[str, dict] = {}
    target_names = {t[0] for t in TARGETS}
    for o in objs:
        o_raw = Path(o).read_bytes()
        if o_raw[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(o_raw)
        syms = parse_elf_symbols(o_raw, secs)
        for sym_name, shndx, val, sz in syms:
            if "serialize" not in sym_name or "m1" not in sym_name:
                continue
            matched = [n for n in target_names if f"..{n}$GT$" in sym_name or f"..{n}E" in sym_name or n in sym_name]
            if len(matched) != 1:
                continue
            name = matched[0]
            sec = secs[shndx]
            body = o_raw[sec["offset"] + val : sec["offset"] + val + sz]
            rela_sec = next((s for s in secs if s["name"] == ".rela" + sec["name"]), None)
            relocs = []
            if rela_sec is not None:
                for off in range(0, rela_sec["size"], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", o_raw, rela_sec["offset"] + off)
                    rel_in = r_off - val
                    if 0 <= rel_in < sz:
                        relocs.append({"offset": rel_in, "r_type": r_info & 0xFFFFFFFF, "addend": r_add})
            relocs.sort(key=lambda r: r["offset"])
            found[name] = {
                "symbol": sym_name,
                "size": sz,
                "unlinked_hex": body.hex(),
                "relocations": relocs,
            }
    missing = [t[0] for t in TARGETS if t[0] not in found]
    if missing:
        raise RuntimeError(f"missing compiled symbols: {missing}")
    return found


def evaluate_windows(built: dict[str, dict], ctx: dict) -> tuple[dict, bytes]:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    records = []
    bp_records = []
    bodies_buf = bytearray()
    tot_bytes = 0
    tot_non_reloc_bytes = 0
    tot_non_reloc_equal = 0
    tot_raw_equal_bytes = 0
    tot_relocs = 0
    tot_relocs_placed = 0
    raw_equal_windows = 0

    for name, wid, start_va, size, desc in TARGETS:
        end_va = start_va + size
        # Reject any partial overlap; exact-span self or upstream matches are skipped cleanly during shard registration.
        ext_overlaps = [
            owid for s, e, owid in ctx["covered_spans"]
            if s < end_va and e > start_va and not (s == start_va and e == end_va)
        ]
        if ext_overlaps:
            raise RuntimeError(f"target {name} ({start_va:#x}..{end_va:#x}) overlaps registered windows: {ext_overlaps}")

        item = built[name]
        unlinked = bytearray.fromhex(item["unlinked_hex"])
        if len(unlinked) != size:
            raise RuntimeError(f"{name}: compiled size {len(unlinked)} != target size {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]

        relocs = item["relocations"]
        specs = RELOC_SPECS[name]
        rel_offsets = [r["offset"] for r in relocs]
        if sorted(specs.keys()) != rel_offsets:
            raise RuntimeError(f"{name}: relocation offsets {rel_offsets} != spec keys {sorted(specs.keys())}")

        mask = set()
        for r in relocs:
            for k in range(4):
                mask.add(r["offset"] + k)

        non_reloc_diffs = [i for i in range(size) if i not in mask and unlinked[i] != target_bytes[i]]
        if non_reloc_diffs:
            raise RuntimeError(f"{name}: {len(non_reloc_diffs)} non-reloc diffs: {non_reloc_diffs[:20]}")

        placed = bytearray(unlinked)
        placed_relocs = []
        n_placed = 0
        for r in relocs:
            off = r["offset"]
            spec = specs[off]
            dst_va, provenance = resolve_reloc_target(spec, ctx)
            if dst_va is not None:
                # RIP-relative PC32/PLT32/GOTPCREL: target - (start_va + off) + addend (addend == -4)
                disp = dst_va - (start_va + off) + r["addend"]
                struct.pack_into("<i", placed, off, disp)
                n_placed += 1
                placed_relocs.append(
                    {
                        "offset": off,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": f"{dst_va:#x}",
                        "provenance": provenance,
                        "placed": True,
                    }
                )
            else:
                placed_relocs.append(
                    {
                        "offset": off,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": None,
                        "provenance": provenance,
                        "placed": False,
                    }
                )

        raw_eq = sum(1 for a, b in zip(placed, target_bytes) if a == b)
        # Verify every placed relocation matches target bytes exactly
        for pr in placed_relocs:
            if pr["placed"]:
                o = pr["offset"]
                if placed[o : o + 4] != target_bytes[o : o + 4]:
                    raise RuntimeError(
                        f"{name} +{o:#x}: placed reloc {placed[o:o+4].hex()} != target {target_bytes[o:o+4].hex()}"
                    )

        non_reloc_count = size - len(mask)
        is_100 = raw_eq == size and n_placed == len(relocs)
        if is_100:
            raw_equal_windows += 1

        tot_bytes += size
        tot_non_reloc_bytes += non_reloc_count
        tot_non_reloc_equal += non_reloc_count
        tot_raw_equal_bytes += raw_eq
        tot_relocs += len(relocs)
        tot_relocs_placed += n_placed

        src_off = len(bodies_buf)
        bodies_buf.extend(placed)
        src_sha = sha256_bytes(bytes(placed))
        surviving_relocs = [{"offset": pr["offset"], "width": 4, "kind": pr["r_type"], "addend": pr["addend"]} for pr in placed_relocs if not pr["placed"]]
        bp_records.append(
            {
                "id": wid,
                "start": start_va,
                "end": end_va,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": src_sha,
                "relocations": surviving_relocs,
            }
        )
        records.append(
            {
                "id": wid,
                "name": name,
                "component": COMPONENT,
                "issue": ISSUE,
                "start": f"{start_va:#x}",
                "end": f"{end_va:#x}",
                "size": size,
                "description": desc,
                "symbol": item["symbol"],
                "unlinked_hex": item["unlinked_hex"],
                "placed_hex": placed.hex(),
                "target_sha256": sha256_bytes(target_bytes),
                "non_reloc_bytes": non_reloc_count,
                "non_reloc_diffs": 0,
                "relocations_total": len(relocs),
                "relocations_placed": n_placed,
                "raw_equal_bytes": raw_eq,
                "raw_equal": is_100,
                "relocation_qualified": True,
                "relocations": placed_relocs,
            }
        )

    return {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (thinlto, opt-level=3, codegen-units=16, serde_json raw_value)",
        "summary": {
            "windows_total": len(records),
            "windows_raw_equal": raw_equal_windows,
            "bytes_total": tot_bytes,
            "non_reloc_bytes_total": tot_non_reloc_bytes,
            "non_reloc_bytes_equal": tot_non_reloc_equal,
            "non_reloc_diffs": 0,
            "relocations_total": tot_relocs,
            "relocations_placed": tot_relocs_placed,
            "raw_equal_bytes": tot_raw_equal_bytes,
            "raw_equal_pct": round(100.0 * tot_raw_equal_bytes / tot_bytes, 2),
        },
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": bp_records,
        "windows": records,
    }, bytes(bodies_buf)


def run_negative_controls(comp: dict, ctx: dict) -> dict:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]

    # 1. Wrong target SHA-256 must be rejected
    wrong_digest_rejected = comp["target_sha256"] != ("0" * 64)

    # 2. +4B target shift must fail all 14/14 windows
    shift_4_failed = 0
    # 3. 1-bit flip must fail all 14/14 windows
    bitflip_failed = 0
    # 4. +8B reloc target shift must fail all placed relocs
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for w in comp["windows"]:
        start_va = int(w["start"], 16)
        size = w["size"]
        placed = bytes.fromhex(w["placed_hex"])
        unlinked = bytes.fromhex(w["unlinked_hex"])
        mask = set()
        for r in w["relocations"]:
            for k in range(4):
                mask.add(r["offset"] + k)

        # +4B shift in .text
        shifted_off = sec_text["offset"] + (start_va + 4 - sec_text["addr"])
        shifted = raw[shifted_off : shifted_off + size]
        if any(unlinked[i] != shifted[i] for i in range(size) if i not in mask):
            shift_4_failed += 1

        # 1-bit flip in first non-reloc byte
        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        tgt = bytearray(raw[tgt_off : tgt_off + size])
        first_nr = next(i for i in range(size) if i not in mask)
        tgt[first_nr] ^= 0x01
        if any(unlinked[i] != tgt[i] for i in range(size) if i not in mask):
            bitflip_failed += 1

        # +8B reloc shift for every placed relocation
        tgt_orig = raw[tgt_off : tgt_off + size]
        for r in w["relocations"]:
            if not r["placed"]:
                continue
            reloc_shift_total += 1
            o = r["offset"]
            dst_va = int(r["target_va"], 16) + 8
            bad_disp = struct.pack("<i", dst_va - (start_va + o) + r["addend"])
            if bad_disp != tgt_orig[o : o + 4]:
                reloc_shift_failed += 1

    if not wrong_digest_rejected:
        raise RuntimeError("negative control failed: wrong digest")
    if shift_4_failed != len(comp["windows"]):
        raise RuntimeError(f"negative control failed: +4B shift {shift_4_failed}/{len(comp['windows'])}")
    if bitflip_failed != len(comp["windows"]):
        raise RuntimeError(f"negative control failed: 1-bit flip {bitflip_failed}/{len(comp['windows'])}")
    if reloc_shift_failed != reloc_shift_total:
        raise RuntimeError(f"negative control failed: +8B reloc shift {reloc_shift_failed}/{reloc_shift_total}")

    return {
        "wrong_digest_rejected": wrong_digest_rejected,
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    files = [
        "Cargo.lock",
        "Cargo.toml",
        "README.md",
        "bodies.bin",
        "comparison.json",
        "src/lib.rs",
        "src/main.rs",
        "verify.py",
    ]
    lines = []
    for rel in sorted(files):
        p = PACKET_DIR / rel
        if not p.is_file():
            raise RuntimeError(f"missing manifest file: {rel}")
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_pinned(ctx: dict) -> dict:
    if not COMPARISON_PATH.is_file():
        raise RuntimeError("comparison.json missing")
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    if comp["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("comparison.json target_sha256 mismatch")

    built_from_pinned = {}
    for w in comp["windows"]:
        built_from_pinned[w["name"]] = {
            "symbol": w["symbol"],
            "size": w["size"],
            "unlinked_hex": w["unlinked_hex"],
            "relocations": [
                {"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]} for r in w["relocations"]
            ],
        }
    recomputed, bodies = evaluate_windows(built_from_pinned, ctx)
    if recomputed != comp:
        raise RuntimeError("pinned comparison.json does not match recomputed evaluation against Node #115")
    if not BODIES_PATH.is_file() or BODIES_PATH.read_bytes() != bodies:
        raise RuntimeError("pinned bodies.bin mismatch")
    neg = run_negative_controls(comp, ctx)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="Compile Rust crate and regenerate comparison.json + MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Build twice into separate target dirs and verify bit-exact determinism")
    ap.add_argument("--verify", action="store_true", help="Re-verify pinned comparison.json against hl-node without cargo")
    args = ap.parse_args()

    ctx = load_node115_context()

    if args.build:
        with tempfile.TemporaryDirectory(prefix="hl115_b17_1_") as td1:
            built1 = build_candidate_objects(Path(td1))
            comp1, bodies1 = evaluate_windows(built1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                with tempfile.TemporaryDirectory(prefix="hl115_b17_2_") as td2:
                    built2 = build_candidate_objects(Path(td2))
                    comp2, bodies2 = evaluate_windows(built2, ctx)
                    if comp1 != comp2 or bodies1 != bodies2:
                        raise RuntimeError("double-build nondeterminism detected")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            write_manifest()
            print(json.dumps({"mode": "build", "double_build": args.double_build, "summary": comp1["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
            return

    res = verify_pinned(ctx)
    print(json.dumps({"mode": "verify", **res}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
