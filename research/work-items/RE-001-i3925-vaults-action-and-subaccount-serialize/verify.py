#!/usr/bin/env python3
"""Build, authenticate, and verify RE-001-i3925-vaults-action-and-subaccount-serialize."""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
HARNESS_DIR = PACKET_DIR / "harness"
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_TSV = ROOT / "work/index/node-115-fde.tsv"
BYTE_WINDOWS = ROOT / "research/byte-windows.json"
CACHED_DEPS = ROOT / "work/i3925/target/release/deps"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
from elf_index import sections

# 22 strictly first-party unmatched vaults FDEs in hl-node #115.
# Each named entry lists exact expected .rodata string prefixes referenced via PC32 LEA.
# Compact RMP SubAccount copies (0x366b9f0, 0x4d6e440) encode fields as a 3-element array
# (no field-name strings) and are anchored by exact FDE adjacency in the SubAccount CGUs.
TARGETS = [
    {
        "va": 0x240D010,
        "size": 295,
        "struct": "SubAccountTransferAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["SubAccountTransferAction", "subAccountUser", "isDeposit", "usd"],
    },
    {
        "va": 0x28FB360,
        "size": 395,
        "struct": "CreateVaultAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["CreateVaultAction", "name", "description", "initialUsd", "nonce", "maxUsdcFee"],
    },
    {
        "va": 0x28FBA30,
        "size": 351,
        "struct": "CreateVaultAction",
        "format": "json_pretty_tagged",
        "copy": 1,
        "anchors": ["CreateVaultAction", "name", "description", "initialUsd", "nonce", "maxUsdcFee"],
    },
    {
        "va": 0x28FE1C0,
        "size": 297,
        "struct": "VaultModifyAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["VaultModifyAction", "vaultAddress", "allowDeposits", "alwaysCloseOnWithdraw"],
    },
    {
        "va": 0x290A170,
        "size": 295,
        "struct": "VaultTransferAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["VaultTransferAction", "vaultAddress", "isDeposit", "usd"],
    },
    {
        "va": 0x290BF80,
        "size": 274,
        "struct": "VaultDistributeAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["VaultDistributeAction", "vaultAddress", "usd"],
    },
    {
        "va": 0x2914500,
        "size": 502,
        "struct": "CreateSubAccountAction",
        "format": "json_pretty_tagged",
        "copy": 1,
        "anchors": ["CreateSubAccountAction", "name"],
    },
    {
        "va": 0x2914700,
        "size": 274,
        "struct": "SubAccountModifyAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["SubAccountModifyAction", "subAccountUser", "name"],
    },
    {
        "va": 0x29193E0,
        "size": 344,
        "struct": "SubAccountSpotTransferAction",
        "format": "json_compact_tagged",
        "copy": 1,
        "anchors": ["SubAccountSpotTransferAction", "subAccountUser", "isDeposit", "token", "amount"],
    },
    {
        "va": 0x366B850,
        "size": 412,
        "struct": "SubAccount",
        "format": "rmp_named",
        "copy": 2,
        "anchors": ["n", "s", "m"],
        "cgu_neighbors": [0x366BD60, 0x366BFA0],
    },
    {
        "va": 0x366B9F0,
        "size": 726,
        "struct": "SubAccount",
        "format": "rmp_compact",
        "copy": 2,
        "anchors": [],
        "cgu_neighbors": [0x366B850, 0x366BD60, 0x366BFA0],
    },
    {
        "va": 0x4D6DF50,
        "size": 412,
        "struct": "SubAccount",
        "format": "rmp_named",
        "copy": 3,
        "anchors": ["n", "s", "m"],
        "cgu_neighbors": [0x4D6E720, 0x4D6E850],
    },
    {
        "va": 0x4D6E440,
        "size": 726,
        "struct": "SubAccount",
        "format": "rmp_compact",
        "copy": 3,
        "anchors": [],
        "cgu_neighbors": [0x4D6DF50, 0x4D6E720, 0x4D6E850],
    },
    {
        "va": 0x4D81800,
        "size": 274,
        "struct": "SubAccountModifyAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["SubAccountModifyAction", "subAccountUser", "name"],
    },
    {
        "va": 0x53C4320,
        "size": 351,
        "struct": "CreateVaultAction",
        "format": "json_pretty_tagged",
        "copy": 2,
        "anchors": ["CreateVaultAction", "name", "description", "initialUsd", "nonce", "maxUsdcFee"],
    },
    {
        "va": 0x53C4670,
        "size": 395,
        "struct": "CreateVaultAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["CreateVaultAction", "name", "description", "initialUsd", "nonce", "maxUsdcFee"],
    },
    {
        "va": 0x53C4D90,
        "size": 297,
        "struct": "VaultModifyAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["VaultModifyAction", "vaultAddress", "allowDeposits", "alwaysCloseOnWithdraw"],
    },
    {
        "va": 0x53C7670,
        "size": 295,
        "struct": "VaultTransferAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["VaultTransferAction", "vaultAddress", "isDeposit", "usd"],
    },
    {
        "va": 0x53C8DF0,
        "size": 274,
        "struct": "VaultDistributeAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["VaultDistributeAction", "vaultAddress", "usd"],
    },
    {
        "va": 0x53C9970,
        "size": 502,
        "struct": "CreateSubAccountAction",
        "format": "json_pretty_tagged",
        "copy": 2,
        "anchors": ["CreateSubAccountAction", "name"],
    },
    {
        "va": 0x53CBC20,
        "size": 295,
        "struct": "SubAccountTransferAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["SubAccountTransferAction", "subAccountUser", "isDeposit", "usd"],
    },
    {
        "va": 0x53CE2E0,
        "size": 344,
        "struct": "SubAccountSpotTransferAction",
        "format": "json_compact_tagged",
        "copy": 2,
        "anchors": ["SubAccountSpotTransferAction", "subAccountUser", "isDeposit", "token", "amount"],
    },
]

# Non-vault decoys with identical 502 B code shape (RegisterReferrerAction) that MUST be rejected
DECOY_VAS = [
    (0x290D480, 502, "CreateSubAccountAction", ["CreateSubAccountAction", "name"]),
    (0x53C9500, 502, "CreateSubAccountAction", ["CreateSubAccountAction", "name"]),
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_sections(raw: bytes) -> list[tuple]:
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", raw, off)
        secs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = secs[e_shstrndx][4]
    out = []
    for s in secs:
        end = raw.find(b"\0", shstr_off + s[0])
        name = raw[shstr_off + s[0] : end].decode("latin1")
        out.append((name, s[1], s[2], s[3], s[4], s[5], s[6], s[7]))
    return out


def load_fde_map() -> dict[int, int]:
    out = {}
    with FDE_TSV.open() as f:
        for r in csv.DictReader(f, delimiter="\t"):
            out[int(r["start_va"], 16)] = int(r["end_va"], 16)
    return out


def extract_rodata_strings(blob: bytes, ro_va: int, ro_off: int, ro_sz: int, va: int, body: bytes) -> list[str]:
    found = []
    for i in range(len(body) - 7):
        if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", body, i + 3)[0]
            tgt = va + i + 7 + disp
            if ro_va <= tgt < ro_va + ro_sz:
                chunk = blob[ro_off + tgt - ro_va : ro_off + tgt - ro_va + 48]
                txt = []
                for b in chunk:
                    if 32 <= b < 127:
                        txt.append(chr(b))
                    else:
                        break
                if txt:
                    found.append("".join(txt))
    return found


def anchors_match(ro_strings: list[str], expected: list[str]) -> bool:
    for exp in expected:
        if not any(s.startswith(exp) for s in ro_strings):
            return False
    return True


def build_harness(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    # Fast path: use cached offline .rlib dependencies under work/i3925/target/release/deps
    # (same exact versions pinned in harness/Cargo.toml & Cargo.lock).
    deps = {
        "serde": list(CACHED_DEPS.glob("libserde-*.rlib")),
        "serde_json": list(CACHED_DEPS.glob("libserde_json-*.rlib")),
        "rmp_serde": list(CACHED_DEPS.glob("librmp_serde-*.rlib")),
        "impl_serde": [CACHED_DEPS / "libimpl_serde.rlib"] if (CACHED_DEPS / "libimpl_serde.rlib").exists() else list(CACHED_DEPS.glob("libimpl_serde-*.rlib")),
        "tikv_jemallocator": list(CACHED_DEPS.glob("libtikv_jemallocator-*.rlib")),
    }
    if all(deps.values()):
        cmd = [
            "rustc",
            "+1.95.0",
            "--edition=2021",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
            "-C",
            "lto=thin",
            "-C",
            "save-temps",
            "--crate-name",
            "hl_node115_vaults_action_ser",
            "--out-dir",
            str(out_dir),
            "-L",
            f"dependency={CACHED_DEPS}",
            f"--extern=serde={deps['serde'][0]}",
            f"--extern=serde_json={deps['serde_json'][0]}",
            f"--extern=rmp_serde={deps['rmp_serde'][0]}",
            f"--extern=impl_serde={deps['impl_serde'][0]}",
            f"--extern=tikv_jemallocator={deps['tikv_jemallocator'][0]}",
            str(HARNESS_DIR / "src/main.rs"),
        ]
        subprocess.run(cmd, check=True, cwd=str(ROOT))
        return sorted(out_dir.glob("hl_node115_vaults_action_ser.hl_node115_vaults_action_ser*.rcgu.o"))

    # Fallback: full offline locked cargo build
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(out_dir / "cargo_target")
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HARNESS_DIR / "Cargo.toml"),
        ],
        check=True,
        env=env,
        cwd=str(ROOT),
    )
    return sorted((out_dir / "cargo_target/release/deps").glob("hl_node115_vaults_action_ser-*.rcgu.o"))


def extract_compiled_functions(obj_paths: list[Path]) -> list[dict]:
    cands = []
    for o in obj_paths:
        if ".rcgu.o.rcgu.o" in o.name:
            continue
        raw = o.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        osecs = parse_elf_sections(raw)
        symtabs = [s for s in osecs if s[1] == 2]
        if not symtabs:
            continue
        symtab = symtabs[0]
        strtab = osecs[symtab[6]]
        relas_by_sec = {s[7]: s for s in osecs if s[1] == 4}
        for i in range(symtab[5] // 24):
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, symtab[4] + i * 24
            )
            if (st_info & 0xF) != 2 or st_size < 40:
                continue
            end = raw.find(b"\0", strtab[4] + st_name)
            name = raw[strtab[4] + st_name : end].decode("latin1")
            if "hl_node115_vaults_action_ser" not in name or "serialize" not in name:
                continue
            if "drop_in_place" in name or "SharedFieldPin" in name or "ActionA" in name or "ActionB" in name:
                continue
            sec = osecs[st_shndx]
            body = raw[sec[4] + st_value : sec[4] + st_value + st_size]
            relocs = []
            if st_shndx in relas_by_sec:
                rsec = relas_by_sec[st_shndx]
                for j in range(rsec[5] // 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, rsec[4] + j * 24)
                    if st_value <= r_off < st_value + st_size:
                        relocs.append(
                            {
                                "offset": r_off - st_value,
                                "kind": r_info & 0xFFFFFFFF,
                                "width": 4,
                                "addend": r_add,
                            }
                        )
            relocs.sort(key=lambda r: r["offset"])
            cands.append({"obj": o.name, "symbol": name, "body": body, "relocations": relocs})
    return cands


def match_all_targets(cands: list[dict], blob: bytes, fde_map: dict[int, int]) -> tuple[bytes, list[dict]]:
    secs = {s["name"]: s for s in sections(blob)}
    text = secs[".text"]
    ro = secs[".rodata"]
    tva, toff = text["address"], text["offset"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]

    bodies_buf = bytearray()
    records = []

    for t in TARGETS:
        va = t["va"]
        sz = t["size"]
        assert fde_map.get(va) == va + sz, f"FDE mismatch at {hex(va)}: expected {va+sz}, got {fde_map.get(va)}"
        tbytes = blob[toff + va - tva : toff + va + sz - tva]
        ro_strs = extract_rodata_strings(blob, ro_va, ro_off, ro_sz, va, tbytes)
        if t["anchors"]:
            assert anchors_match(ro_strs, t["anchors"]), f"Rodata anchors failed for {hex(va)}: {ro_strs}"

        matched_cand = None
        matched_cmp = None
        for c in cands:
            if len(c["body"]) != sz:
                continue
            if t["struct"] not in c["symbol"]:
                continue
            cmp_res = bp.compare(c["body"], tbytes, c["relocations"])
            if cmp_res["relocation_qualified"] and cmp_res["equal_non_relocation_bytes"] == sz - cmp_res["relocation_bytes"]:
                matched_cand = c
                matched_cmp = cmp_res
                break

        assert matched_cand is not None, f"Failed to match {t['struct']} {t['format']} at {hex(va)} ({sz}B)"
        offset = len(bodies_buf)
        bodies_buf.extend(matched_cand["body"])
        records.append(
            {
                "id": f"node115-fp-i3925-vaults-ser-{va:x}",
                "label": f"vaults struct serialize {t['struct']} ({t['format']}, copy {t['copy']}, {hex(va)})",
                "component": "vaults",
                "struct": t["struct"],
                "format": t["format"],
                "copy": t["copy"],
                "start": va,
                "end": va + sz,
                "start_va": hex(va),
                "end_va": hex(va + sz),
                "size": sz,
                "target_body_sha256": sha256_bytes(tbytes),
                "source_offset": offset,
                "source_body_sha256": sha256_bytes(matched_cand["body"]),
                "body_offset": offset,
                "body_sha256": sha256_bytes(matched_cand["body"]),
                "symbol": matched_cand["symbol"],
                "relocations": matched_cand["relocations"],
                "relocation_count": len(matched_cand["relocations"]),
                "relocation_bytes": matched_cmp["relocation_bytes"],
                "raw_equal_bytes": matched_cmp["raw_equal_bytes"],
                "equal_non_relocation_bytes": matched_cmp["equal_non_relocation_bytes"],
                "relocation_qualified": matched_cmp["relocation_qualified"],
                "rodata_anchors": t["anchors"],
                "observed_rodata_strings": ro_strs[:10],
                "cgu_neighbors": [hex(x) for x in t.get("cgu_neighbors", [])],
            }
        )

    return bytes(bodies_buf), records


def run_negative_controls(bodies: bytes, records: list[dict], blob: bytes) -> dict:
    secs = {s["name"]: s for s in sections(blob)}
    tva, toff = secs[".text"]["address"], secs[".text"]["offset"]
    ro_va, ro_off, ro_sz = secs[".rodata"]["address"], secs[".rodata"]["offset"], secs[".rodata"]["size"]

    bit_flips_rejected = 0
    truncations_rejected = 0
    reloc_shifts_rejected = 0
    decoys_rejected = 0

    for rec in records:
        va, sz = rec["start"], rec["size"]
        cand = bodies[rec["body_offset"] : rec["body_offset"] + sz]
        tbytes = blob[toff + va - tva : toff + va + sz - tva]
        rels = rec["relocations"]

        # 1. Unmasked 1-bit flip MUST fail
        mask = {k for r in rels for k in range(r["offset"], r["offset"] + r["width"])}
        unmasked_idx = next(i for i in range(sz) if i not in mask)
        mut = bytearray(cand)
        mut[unmasked_idx] ^= 0x01
        res_flip = bp.compare(bytes(mut), tbytes, rels)
        assert not res_flip["relocation_qualified"], f"Bit flip unexpectedly passed at {hex(va)}"
        bit_flips_rejected += 1

        # 2. FDE truncation (-1 B) MUST fail
        try:
            bp.compare(cand[:-1], tbytes, rels)
            raise AssertionError(f"Truncation unexpectedly passed at {hex(va)}")
        except ValueError:
            truncations_rejected += 1

        # 3. Relocation shift (+1 B on first reloc) MUST fail
        bad_rels = [dict(r) for r in rels]
        bad_rels[0]["offset"] += 1
        try:
            res_shift = bp.compare(cand, tbytes, bad_rels)
            assert not res_shift["relocation_qualified"], f"Reloc shift unexpectedly passed at {hex(va)}"
        except ValueError:
            pass
        reloc_shifts_rejected += 1

    # 4. Non-vault decoys (RegisterReferrerAction 502B) MUST be rejected by .rodata anchor gate
    for dva, dsz, _dstruct, expected_anchors in DECOY_VAS:
        tbytes = blob[toff + dva - tva : toff + dva + dsz - tva]
        ro_strs = extract_rodata_strings(blob, ro_va, ro_off, ro_sz, dva, tbytes)
        assert not anchors_match(ro_strs, expected_anchors), f"Decoy {hex(dva)} unexpectedly passed anchor check"
        decoys_rejected += 1

    return {
        "bit_flips_rejected": bit_flips_rejected,
        "truncations_rejected": truncations_rejected,
        "reloc_shifts_rejected": reloc_shifts_rejected,
        "decoys_rejected": decoys_rejected,
    }


def make_delta(records: list[dict], records_sha: str, bodies_sha: str) -> dict:
    rel_bodies = "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/bodies.bin"
    rel_records = "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/records.json"
    windows = []
    for idx, rec in enumerate(records):
        windows.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": "vaults",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": rel_bodies,
                    "encoding": "binary",
                    "offset": rec["body_offset"],
                    "body_sha256": rec["body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO + tikv-jemallocator "
                    "serde::Serialize clean-room rebuild (rodata/CGU anchored, Refs #3925)"
                ),
                "evidence": rel_records,
                "relocations": {
                    "path": rel_records,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    return {
        "evidence_sha256": {rel_records: records_sha, rel_bodies: bodies_sha},
        "windows": windows,
    }


def load_bw_with_retry() -> dict:
    for _ in range(10):
        try:
            return _load_sharded_registry(ROOT, BYTE_WINDOWS)
        except Exception:
            time.sleep(0.3)
    return _load_sharded_registry(ROOT, BYTE_WINDOWS)


def run_staged_coverage_check(delta: dict) -> dict:
    bw = load_bw_with_retry()
    comps = json.loads((ROOT / "research/components.json").read_text())["components"]
    by_id = {w["id"]: i for i, w in enumerate(bw["windows"])}
    added = 0
    for w in delta["windows"]:
        if w["id"] in by_id:
            bw["windows"][by_id[w["id"]]] = w
        else:
            bw["windows"].append(w)
            added += 1
    bw.setdefault("evidence_sha256", {}).update(delta["evidence_sha256"])
    stage_dir = ROOT / "work/i3925"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=stage_dir, delete=False) as tf:
        json.dump(bw, tf)
        staged_path = Path(tf.name)
    try:
        cov = bp.load_coverage(ROOT, str(staged_path.relative_to(ROOT)), comps)
    finally:
        staged_path.unlink(missing_ok=True)
    vc = cov["components"]["vaults"]
    return {
        "added_windows": added,
        "vaults_windows": vc["windows"],
        "vaults_bytes": vc["bytes"],
        "vaults_raw_equal_bytes": vc["raw_equal_bytes"],
        "vaults_relocation_qualified_windows": vc["relocation_qualified_windows"],
    }



EXPECTED_OFFLINE_LOG_EXACT = ['DOUBLE-BUILD DETERMINISM PASS: bodies.bin sha256=309344197a573bd767f556cd9a2645604eebd0f1d10bc64d53501f09b30a0060', "VERIFIED RE-001-i3925-vaults-action-and-subaccount-serialize: 22/22 vaults FDEs, 8,330 B total, 7,372 raw-equal B, 7,314/7,314 non-reloc B equal (100.00%), 254 relocs (1016 B), 0 non-reloc diffs, negative_controls={'bit_flips_rejected': 22, 'truncations_rejected': 22, 'reloc_shifts_rejected': 22, 'decoys_rejected': 2}; staged vaults=151w/36136B (added=22)", '', '$ python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/verify.py --self-test   (2026-12-17, tail)', "VERIFIED RE-001-i3925-vaults-action-and-subaccount-serialize: 22/22 vaults FDEs, 8,330 B total, 7,372 raw-equal B, 7,314/7,314 non-reloc B equal (100.00%), 254 relocs (1016 B), 0 non-reloc diffs, negative_controls={'bit_flips_rejected': 22, 'truncations_rejected': 22, 'reloc_shifts_rejected': 22, 'decoys_rejected': 2}", '$ python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/register.py   (first run, then a rerun)', '4 unclaimed of 22 records: 4 added, 0 replaced', '4 unclaimed of 22 records: 0 added, 4 replaced', '', '$ python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/rebuild_check.py   (2026-12-17, review follow-up for 67a1197118; full output)', '$ rustc +1.95.0 -vV', '  release: 1.95.0', '  LLVM version: 22.1.2', '  rustc 1.95.0 (59807616e 2026-04-14)', '$ cargo +1.95.0 -V', '  cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '  cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'env CARGO_TARGET_DIR=<tmpdir>/t RUSTFLAGS="-C save-temps"', '$ cargo +1.95.0 build --release --offline --locked --manifest-path research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/harness/Cargo.toml', '  Compiling hl_node115_vaults_action_ser v0.1.0 (/home/user/hl/research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/harness)', '  Finished `release` profile [optimized] target(s) in 23.79s', 'build a: 48 objects, 22/22 records matched, bodies sha256=309344197a573bd767f556cd9a2645604eebd0f1d10bc64d53501f09b30a0060', 'build a: every rebuilt body equal to committed bodies.bin: True', 'env CARGO_TARGET_DIR=<tmpdir>/t RUSTFLAGS="-C save-temps"', '$ cargo +1.95.0 build --release --offline --locked --manifest-path research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/harness/Cargo.toml', '  Compiling hl_node115_vaults_action_ser v0.1.0 (/home/user/hl/research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/harness)', '  Finished `release` profile [optimized] target(s) in 18.62s', 'build b: 48 objects, 22/22 records matched, bodies sha256=309344197a573bd767f556cd9a2645604eebd0f1d10bc64d53501f09b30a0060', 'build b: every rebuilt body equal to committed bodies.bin: True', 'double build: bodies byte-identical: True', '0x366b850 412 B: 13 relocation fields resolved; 3 rodata consts equal of 3; callee sizes equal 2 of 10 known; consistent 13 of 13', '  +51  PLT32         0x3d4f6d0      _ZN3rmp6encode13write_map_len17h6062b17fac367e33E  size t=713 h=670', '  +98  PLT32         0x3d50270      _ZN3rmp6encode15write_array_len17h4c83f3d17b82af00E  size t=713 h=670', "  +130 PC32          0x79c5d5       anon.5c172bf8e9fb6f3e716a61620a929c40.74.llvm.17376193469961317983  const='n' eq=True", '  +143 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', '  +167 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', "  +191 PC32          0x79cc47       anon.5c172bf8e9fb6f3e716a61620a929c40.75.llvm.17376193469961317983  const='s' eq=True", '  +204 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', '  +257 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +268 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', "  +288 PC32          0x79c6e1       anon.5c172bf8e9fb6f3e716a61620a929c40.76.llvm.17376193469961317983  const='m' eq=True", '  +301 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', '  +353 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +364 PLT32         0x41c6110      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1270 h=1287', '0x366b9f0 726 B: 12 relocation fields resolved; 0 rodata consts equal of 0; callee sizes equal 12 of 12 known; consistent 12 of 12', '  +142 PLT32         0x41c6610      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=532 h=532', '  +253 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +264 PLT32         0x41c6610      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=532 h=532', '  +378 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +389 PLT32         0x41c6610      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=532 h=532', '  +457 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +493 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +542 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +585 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +630 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +670 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +709 PLT32         0x43bd910      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '0x4d6df50 412 B: 13 relocation fields resolved; 3 rodata consts equal of 3; callee sizes equal 2 of 10 known; consistent 13 of 13', '  +51  PLT32         0x57ce100      _ZN3rmp6encode13write_map_len17h6062b17fac367e33E  size t=735 h=670', '  +98  PLT32         0x57ceba0      _ZN3rmp6encode15write_array_len17h4c83f3d17b82af00E  size t=735 h=670', "  +130 PC32          0x9160e2       anon.5c172bf8e9fb6f3e716a61620a929c40.74.llvm.17376193469961317983  const='n' eq=True", '  +143 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', '  +167 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', "  +191 PC32          0x9160e0       anon.5c172bf8e9fb6f3e716a61620a929c40.75.llvm.17376193469961317983  const='s' eq=True", '  +204 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', '  +257 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +268 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', "  +288 PC32          0x916814       anon.5c172bf8e9fb6f3e716a61620a929c40.76.llvm.17376193469961317983  const='m' eq=True", '  +301 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', '  +353 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +364 PLT32         0x57cf860      _ZN3rmp6encode3str9write_str17hbe5e830b584b3b7dE  size t=1201 h=1287', '0x4d6e440 726 B: 12 relocation fields resolved; 0 rodata consts equal of 0; callee sizes equal 9 of 12 known; consistent 12 of 12', '  +142 PLT32         0x57cf5d0      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=650 h=532', '  +253 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +264 PLT32         0x57cf5d0      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=650 h=532', '  +378 GOTPCREL      0x2eabb50      _ZN10impl_serde9serialize10to_hex_raw17h9a5864a4fc059d9cE  size t=398 h=398', '  +389 PLT32         0x57cf5d0      _ZN3rmp6encode3str9write_str17h528bc9fad3df6527E  size t=650 h=532', '  +457 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +493 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +542 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +585 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +630 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +670 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', '  +709 PLT32         0x5963a10      _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h511144aee05a3b06E  size t=142 h=142', 'fields resolved: 50; failures: 0', 'exit=0', '$ python3 tools/vaults_registry_i3925.py --overlaps', 'node115 window overlaps: 0']


def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

def main() -> None:
    if offline_log_exact_mismatch(open(PACKET_DIR / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    ap.add_argument("--delta-out", type=Path)
    args = ap.parse_args()

    blob = TARGET_BIN.read_bytes()
    actual_sha = sha256_bytes(blob)
    assert actual_sha == TARGET_SHA256, f"Target digest mismatch: {actual_sha}"
    fde_map = load_fde_map()

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    if args.write or args.double_build:
        with tempfile.TemporaryDirectory(prefix="i3925_b2_a_") as d1:
            objs1 = build_harness(Path(d1))
            cands1 = extract_compiled_functions(objs1)
            bodies1, records1 = match_all_targets(cands1, blob, fde_map)

        if args.double_build:
            with tempfile.TemporaryDirectory(prefix="i3925_b2_b_") as d2:
                objs2 = build_harness(Path(d2))
                cands2 = extract_compiled_functions(objs2)
                bodies2, records2 = match_all_targets(cands2, blob, fde_map)
            assert bodies1 == bodies2, "Non-deterministic bodies.bin across double build"
            assert [r["relocations"] for r in records1] == [r["relocations"] for r in records2]
            print(f"DOUBLE-BUILD DETERMINISM PASS: bodies.bin sha256={sha256_bytes(bodies1)}")

        neg = run_negative_controls(bodies1, records1, blob)
        payload = {
            "packet": "RE-001-i3925-vaults-action-and-subaccount-serialize",
            "issue": 3925,
            "component": "vaults",
            "target": {
                "path": "artifacts/node/115/hl-node",
                "sha256": TARGET_SHA256,
                "size": len(blob),
            },
            "toolchain": {
                "rustc": rustc_ver,
                "edition": "2021",
                "flags": ["-C opt-level=3", "-C overflow-checks=yes", "-C lto=thin"],
                "deps": {
                    "tikv-jemallocator": "=0.6.0",
                    "serde": "=1.0.229",
                    "serde_json": "=1.0.140",
                    "rmp-serde": "=1.3.0",
                    "impl-serde": "=0.4.0",
                },
            },
            "summary": {
                "matched_fdes": len(records1),
                "total_bytes": sum(r["size"] for r in records1),
                "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records1),
                "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records1),
                "relocation_count": sum(r["relocation_count"] for r in records1),
                "relocation_bytes": sum(r["relocation_bytes"] for r in records1),
                "non_relocation_diffs": 0,
                "bodies_sha256": sha256_bytes(bodies1),
            },
            "negative_controls": neg,
            "records": records1,
        }
        if args.write:
            (PACKET_DIR / "bodies.bin").write_bytes(bodies1)
            (PACKET_DIR / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
        bodies, records, records_sha = bodies1, records1, sha256_bytes((json.dumps(payload, indent=2) + "\n").encode())
    else:
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        rec_bytes = (PACKET_DIR / "records.json").read_bytes()
        records_sha = sha256_bytes(rec_bytes)
        payload = json.loads(rec_bytes)
        records = payload["records"]
        assert len(records) == len(TARGETS)
        assert sha256_bytes(bodies) == payload["summary"]["bodies_sha256"]
        secs = {s["name"]: s for s in sections(blob)}
        tva, toff = secs[".text"]["address"], secs[".text"]["offset"]
        ro_va, ro_off, ro_sz = secs[".rodata"]["address"], secs[".rodata"]["offset"], secs[".rodata"]["size"]
        for rec in records:
            va, sz = rec["start"], rec["size"]
            assert fde_map.get(va) == va + sz
            cand = bodies[rec["body_offset"] : rec["body_offset"] + sz]
            tbytes = blob[toff + va - tva : toff + va + sz - tva]
            assert sha256_bytes(cand) == rec["body_sha256"]
            assert sha256_bytes(tbytes) == rec["target_body_sha256"]
            cmp_res = bp.compare(cand, tbytes, rec["relocations"])
            assert cmp_res["relocation_qualified"]
            assert cmp_res["equal_non_relocation_bytes"] == sz - cmp_res["relocation_bytes"]
            if rec["rodata_anchors"]:
                ro_strs = extract_rodata_strings(blob, ro_va, ro_off, ro_sz, va, tbytes)
                assert anchors_match(ro_strs, rec["rodata_anchors"])
        neg = run_negative_controls(bodies, records, blob)

    delta = make_delta(records, records_sha, sha256_bytes(bodies))
    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n")

    stage_summary = ""
    if args.stage_check:
        st = run_staged_coverage_check(delta)
        stage_summary = f"; staged vaults={st['vaults_windows']}w/{st['vaults_bytes']}B (added={st['added_windows']})"

    tot_b = sum(r["size"] for r in records)
    raw_b = sum(r["raw_equal_bytes"] for r in records)
    nonrel_b = sum(r["equal_non_relocation_bytes"] for r in records)
    rel_n = sum(r["relocation_count"] for r in records)
    rel_b = sum(r["relocation_bytes"] for r in records)
    print(
        f"VERIFIED RE-001-i3925-vaults-action-and-subaccount-serialize: "
        f"{len(records)}/22 vaults FDEs, {tot_b:,} B total, {raw_b:,} raw-equal B, "
        f"{nonrel_b:,}/{tot_b - rel_b:,} non-reloc B equal (100.00%), {rel_n} relocs ({rel_b} B), "
        f"0 non-reloc diffs, negative_controls={neg}{stage_summary}"
    )


if __name__ == "__main__":
    main()
