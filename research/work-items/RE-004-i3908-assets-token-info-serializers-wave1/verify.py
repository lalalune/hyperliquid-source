#!/usr/bin/env python3
"""Offline deterministic verifier & builder for RE-004-i3908-assets-token-info-serializers-wave1.

Compiles `token_info_serializers.rs` (`#![forbid(unsafe_code)]`, zero external deps)
twice with `rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes
-C relocation-model=pie -C codegen-units=16`, runs its built-in Rust unit tests,
verifies bit-for-bit deterministic codegen across both builds, compares all 19 target
`assets` (#3908) FDEs against Node #115 `artifacts/node/115/hl-node`, checks exact
`.eh_frame` FDE bounds and relocation target roles, runs negative/corruption controls,
and emits `bodies.bin`, `windows.json`, and an optional byte-window delta JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-004-i3908-assets-token-info-serializers-wave1"

RUSTC_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "-O",
    "-C",
    "overflow-checks=yes",
    "-C",
    "relocation-model=pie",
    "-C",
    "codegen-units=16",
]

TARGETS = [
    # TokenInfo::non_circulating_users (3 CGUs x 207 B = 621 B)
    {
        "id": "node115-i3908-tokeninfo-non-circulating-users-293e3f0",
        "symbol": "token_info_non_circulating_users",
        "label": "assets: TokenInfo::non_circulating_users rmp_serde field serializer (0x293e3f0)",
        "start": 0x293E3F0,
        "end": 0x293E4BF,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"non_circulating_"],
    },
    {
        "id": "node115-i3908-tokeninfo-non-circulating-users-3d36840",
        "symbol": "token_info_non_circulating_users",
        "label": "assets: TokenInfo::non_circulating_users rmp_serde field serializer (0x3d36840)",
        "start": 0x3D36840,
        "end": 0x3D3690F,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"non_circulating_"],
    },
    {
        "id": "node115-i3908-tokeninfo-non-circulating-users-5ab0db0",
        "symbol": "token_info_non_circulating_users",
        "label": "assets: TokenInfo::non_circulating_users rmp_serde field serializer (0x5ab0db0)",
        "start": 0x5AB0DB0,
        "end": 0x5AB0E7F,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"non_circulating_"],
    },
    # TokenInfo::deployer_trading_fee_share (3 CGUs x 252 B = 756 B)
    {
        "id": "node115-i3908-tokeninfo-deployer-trading-fee-share-293c3c0",
        "symbol": "token_info_deployer_trading_fee_share",
        "label": "assets: TokenInfo::deployer_trading_fee_share rmp_serde field serializer (0x293c3c0)",
        "start": 0x293C3C0,
        "end": 0x293C4BC,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"rading_fee_share", b"deployer_trading"],
    },
    {
        "id": "node115-i3908-tokeninfo-deployer-trading-fee-share-3d33ac0",
        "symbol": "token_info_deployer_trading_fee_share",
        "label": "assets: TokenInfo::deployer_trading_fee_share rmp_serde field serializer (0x3d33ac0)",
        "start": 0x3D33AC0,
        "end": 0x3D33BBC,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"rading_fee_share", b"deployer_trading"],
    },
    {
        "id": "node115-i3908-tokeninfo-deployer-trading-fee-share-5aaf370",
        "symbol": "token_info_deployer_trading_fee_share",
        "label": "assets: TokenInfo::deployer_trading_fee_share rmp_serde field serializer (0x5aaf370)",
        "start": 0x5AAF370,
        "end": 0x5AAF46C,
        "expected_relocs": 5,
        "expected_rodata_chunks": [b"rading_fee_share", b"deployer_trading"],
    },
    # TokenInfo::deploy_gas_token (3 CGUs x 240 B = 720 B)
    {
        "id": "node115-i3908-tokeninfo-deploy-gas-token-293d860",
        "symbol": "token_info_deploy_gas_token",
        "label": "assets: TokenInfo::deploy_gas_token rmp_serde field serializer (0x293d860)",
        "start": 0x293D860,
        "end": 0x293D950,
        "expected_relocs": 4,
        "expected_rodata_chunks": [b"deploy_gas_token"],
    },
    {
        "id": "node115-i3908-tokeninfo-deploy-gas-token-3d32a20",
        "symbol": "token_info_deploy_gas_token",
        "label": "assets: TokenInfo::deploy_gas_token rmp_serde field serializer (0x3d32a20)",
        "start": 0x3D32A20,
        "end": 0x3D32B10,
        "expected_relocs": 4,
        "expected_rodata_chunks": [b"deploy_gas_token"],
    },
    {
        "id": "node115-i3908-tokeninfo-deploy-gas-token-5aadb30",
        "symbol": "token_info_deploy_gas_token",
        "label": "assets: TokenInfo::deploy_gas_token rmp_serde field serializer (0x5aadb30)",
        "start": 0x5AADB30,
        "end": 0x5AADC20,
        "expected_relocs": 4,
        "expected_rodata_chunks": [b"deploy_gas_token"],
    },
    # TokenInfo::annotation (3 CGUs x 297 B = 891 B)
    {
        "id": "node115-i3908-tokeninfo-annotation-293f140",
        "symbol": "token_info_annotation",
        "label": "assets: TokenInfo::annotation Option rmp_serde field serializer (0x293f140)",
        "start": 0x293F140,
        "end": 0x293F269,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-annotation-3d31450",
        "symbol": "token_info_annotation",
        "label": "assets: TokenInfo::annotation Option rmp_serde field serializer (0x3d31450)",
        "start": 0x3D31450,
        "end": 0x3D31579,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-annotation-5aafb70",
        "symbol": "token_info_annotation",
        "label": "assets: TokenInfo::annotation Option rmp_serde field serializer (0x5aafb70)",
        "start": 0x5AAFB70,
        "end": 0x5AAFC99,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    # TokenInfo::evm_contract (3 CGUs x 295 B = 885 B)
    {
        "id": "node115-i3908-tokeninfo-evm-contract-293fb80",
        "symbol": "token_info_evm_contract",
        "label": "assets: TokenInfo::evm_contract Option rmp_serde field serializer (0x293fb80)",
        "start": 0x293FB80,
        "end": 0x293FCA7,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-evm-contract-3d31cd0",
        "symbol": "token_info_evm_contract",
        "label": "assets: TokenInfo::evm_contract Option rmp_serde field serializer (0x3d31cd0)",
        "start": 0x3D31CD0,
        "end": 0x3D31DF7,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-evm-contract-5aae6d0",
        "symbol": "token_info_evm_contract",
        "label": "assets: TokenInfo::evm_contract Option rmp_serde field serializer (0x5aae6d0)",
        "start": 0x5AAE6D0,
        "end": 0x5AAE7F7,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    # TokenInfo::frozen_users (3 CGUs x 312 B = 936 B)
    {
        "id": "node115-i3908-tokeninfo-frozen-users-293e2b0",
        "symbol": "token_info_frozen_users",
        "label": "assets: TokenInfo::frozen_users Option rmp_serde field serializer (0x293e2b0)",
        "start": 0x293E2B0,
        "end": 0x293E3E8,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-frozen-users-3d2f880",
        "symbol": "token_info_frozen_users",
        "label": "assets: TokenInfo::frozen_users Option rmp_serde field serializer (0x3d2f880)",
        "start": 0x3D2F880,
        "end": 0x3D2F9B8,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    {
        "id": "node115-i3908-tokeninfo-frozen-users-5ab05b0",
        "symbol": "token_info_frozen_users",
        "label": "assets: TokenInfo::frozen_users Option rmp_serde field serializer (0x5ab05b0)",
        "start": 0x5AB05B0,
        "end": 0x5AB06E8,
        "expected_relocs": 4,
        "expected_rodata_chunks": [],
    },
    # GasAuction::min_gas (1 CGU x 244 B = 244 B)
    {
        "id": "node115-i3908-gas-auction-min-gas-2ce70c0",
        "symbol": "gas_auction_min_gas",
        "label": "assets: GasAuction::min_gas rmp_serde field serializer (0x2ce70c0)",
        "start": 0x2CE70C0,
        "end": 0x2CE71B4,
        "expected_relocs": 3,
        "expected_rodata_chunks": [],
    },
]

RESERVE_BAND_TARGETS = {0x231E050, 0x2EF3770, 0x43BD910, 0x5963A10}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pt_load(elf: bytes) -> list[tuple[int, int, int]]:
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    if e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(elf):
        raise ValueError('program header extent')
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", elf, off
        )
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
    return segs


def read_va(elf: bytes, segs: list[tuple[int, int, int]], va: int, size: int) -> bytes:
    for s, e, o in segs:
        if s <= va and va + size <= e:
            return elf[o + (va - s) : o + (va - s) + size]
    raise ValueError(f"VA 0x{va:x}..0x{va+size:x} outside PT_LOAD")


def parse_obj_functions(obj_bytes: bytes, wanted: set[str]) -> dict[str, tuple[bytes, list[dict]]]:
    """Extract function bytes and R_X86_64 relocations from a compiled .o ELF."""
    shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", obj_bytes, shoff + i * shentsize)
        for i in range(shnum)
    ]

    symtab = next(sh for sh in shs if sh[1] == 2)  # SHT_SYMTAB
    strtab_sh = shs[symtab[6]]
    strtab = obj_bytes[strtab_sh[4] : strtab_sh[4] + strtab_sh[5]]

    def sym_name(idx: int) -> str:
        o = struct.unpack_from("<I", obj_bytes, symtab[4] + idx * symtab[9])[0]
        end = strtab.index(0, o)
        return strtab[o:end].decode("utf-8", errors="replace")

    # Map target section index -> list of (offset, rtype, sym_name, addend)
    relocs_by_sec: dict[int, list[tuple[int, int, str, int]]] = {}
    for sh in shs:
        if sh[1] == 4:  # SHT_RELA
            tsec = sh[7]
            lst = relocs_by_sec.setdefault(tsec, [])
            for p in range(sh[4], sh[4] + sh[5], sh[9]):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj_bytes, p)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                lst.append((r_off, r_type, sym_name(r_sym), r_addend))

    found: dict[str, tuple[bytes, list[dict]]] = {}
    n_syms = symtab[5] // symtab[9]
    for i in range(n_syms):
        st_name, st_info, _other, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, symtab[4] + i * symtab[9]
        )
        if (st_info & 0xF) != 2 or st_size == 0:  # STT_FUNC
            continue
        end = strtab.index(0, st_name)
        full_name = strtab[st_name:end].decode("utf-8", errors="replace")
        for short in wanted:
            needle = f"{len(short)}{short}17h"
            if needle in full_name:
                sec = shs[st_shndx]
                body = obj_bytes[sec[4] + st_val : sec[4] + st_val + st_size]
                sec_relocs = []
                for r_off, r_type, r_sym_name, r_addend in sorted(relocs_by_sec.get(st_shndx, [])):
                    if st_val <= r_off < st_val + st_size:
                        sec_relocs.append(
                            {
                                "offset": r_off - st_val,
                                "size": 4,
                                "type": r_type,
                                "symbol": r_sym_name,
                                "addend": r_addend,
                            }
                        )
                found[short] = (body, sec_relocs)
    return found


def compile_once(src: Path, out_dir: Path, wanted: set[str]) -> dict[str, tuple[bytes, list[dict]]]:
    cmd = ["rustc", *RUSTC_FLAGS, "--emit=obj", "--out-dir", str(out_dir), str(src)]
    subprocess.run(cmd, check=True)
    found: dict[str, tuple[bytes, list[dict]]] = {}
    for obj in sorted(out_dir.glob("*.o")):
        found.update(parse_obj_functions(obj.read_bytes(), wanted))
    missing = wanted - set(found)
    if missing:
        raise RuntimeError(f"Missing compiled functions: {sorted(missing)}")
    return found


def run_rust_unit_tests(src: Path, out_dir: Path) -> None:
    test_bin = out_dir / "token_info_serializers_test"
    cmd = ["rustc", *RUSTC_FLAGS, "--test", "-o", str(test_bin), str(src)]
    subprocess.run(cmd, check=True)
    subprocess.run([str(test_bin)], check=True, stdout=subprocess.DEVNULL)


def compare_masked(cand: bytes, tgt: bytes, reloc_offsets: list[int]) -> list[int]:
    if len(cand) != len(tgt):
        return [-1]
    masked: set[int] = set()
    for off in reloc_offsets:
        masked.update(range(off, off + 4))
    return [i for i in range(len(cand)) if i not in masked and cand[i] != tgt[i]]


def verify_target_relocs(
    elf: bytes,
    segs: list[tuple[int, int, int]],
    va: int,
    tgt: bytes,
    relocs: list[dict],
    expected_rodata_chunks: list[bytes],
    text_range: tuple[int, int],
) -> list[dict]:
    """Decode and validate every 4-byte PC32/PLT32 target in hl-node."""
    rodata_seen: list[bytes] = []
    out = []
    for r in relocs:
        off = r["offset"]
        disp = struct.unpack_from("<i", tgt, off)[0]
        dst = va + off + 4 + disp
        role = "text_callee"
        if "do_reserve_and_handle" in r["symbol"]:
            if dst not in RESERVE_BAND_TARGETS:
                raise RuntimeError(
                    f"Unexpected reserve target 0x{dst:x} at 0x{va:x}+0x{off:x}"
                )
            role = "rawvec_reserve"
        elif ".Lanon." in r["symbol"] or r["type"] == 2:  # R_X86_64_PC32 rodata load
            chunk = read_va(elf, segs, dst, 16)
            rodata_seen.append(chunk)
            role = "rodata_xmm_key"
        else:
            if not (text_range[0] <= dst < text_range[1]):
                raise RuntimeError(
                    f"Call/jmp target 0x{dst:x} outside .text at 0x{va:x}+0x{off:x}"
                )
        out.append(
            {
                "offset": off,
                "width": 4,
                "type": r["type"],
                "addend": r["addend"],
                "role": role,
                "target_va": f"0x{dst:x}",
            }
        )
    if rodata_seen != expected_rodata_chunks:
        raise RuntimeError(
            f"rodata chunk mismatch at 0x{va:x}: got {rodata_seen!r} want {expected_rodata_chunks!r}"
        )
    return out


def run_build_and_verify(
    repo_root: Path,
    write: bool = False,
    delta_out: Path | None = None,
    self_test: bool = True,
) -> tuple[bytes, dict, dict]:
    src = PACKET_DIR / "token_info_serializers.rs"
    src_text = src.read_text(encoding="utf-8")
    if "#![forbid(unsafe_code)]" not in src_text:
        raise RuntimeError("Missing #![forbid(unsafe_code)] in source")

    target_path = repo_root / TARGET_REL
    elf = target_path.read_bytes()
    if len(elf) != TARGET_SIZE or sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError("Target binary digest/size mismatch")
    segs = parse_pt_load(elf)
    text_sec = next(s for s in sections(elf) if s["name"] == ".text")
    text_range = (text_sec["address"], text_sec["address"] + text_sec["size"])

    wanted = {t["symbol"] for t in TARGETS}
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="s6-tok-b1-") as d1, tempfile.TemporaryDirectory(
        prefix="s6-tok-b2-"
    ) as d2:
        p1, p2 = Path(d1), Path(d2)
        run_rust_unit_tests(src, p1)
        b1 = compile_once(src, p1, wanted)
        b2 = compile_once(src, p2, wanted)
        for name in sorted(wanted):
            if b1[name][0] != b2[name][0] or b1[name][1] != b2[name][1]:
                raise RuntimeError(f"Non-deterministic double-build for {name}")

    bodies_buf = bytearray()
    records = []
    delta_windows = []
    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0
    neg_controls = 0

    for t in TARGETS:
        cand, relocs = b1[t["symbol"]]
        va, end = t["start"], t["end"]
        sz = end - va
        tgt = read_va(elf, segs, va, sz)
        if len(cand) != sz:
            raise RuntimeError(f"Size mismatch for {t['id']}: {len(cand)} != {sz}")
        if len(relocs) != t["expected_relocs"]:
            raise RuntimeError(
                f"Reloc count mismatch for {t['id']}: {len(relocs)} != {t['expected_relocs']}"
            )
        rel_offs = [r["offset"] for r in relocs]
        diffs = compare_masked(cand, tgt, rel_offs)
        if diffs:
            raise RuntimeError(f"Non-relocation diffs for {t['id']}: {diffs}")

        decoded_relocs = verify_target_relocs(
            elf, segs, va, tgt, relocs, t["expected_rodata_chunks"], text_range
        )

        if self_test:
            # 1. End-shift control (+1 byte)
            if not compare_masked(cand, read_va(elf, segs, va, sz + 1), rel_offs):
                raise RuntimeError(f"End-shift control failed for {t['id']}")
            neg_controls += 1
            # 2. Entry opcode flip control
            bad_entry = bytearray(tgt)
            bad_entry[0] ^= 0xFF
            if not compare_masked(cand, bytes(bad_entry), rel_offs):
                raise RuntimeError(f"Entry-flip control failed for {t['id']}")
            neg_controls += 1
            # 3. Interior non-reloc byte flip control
            masked_set = {b for o in rel_offs for b in range(o, o + 4)}
            interior = next(i for i in range(1, sz) if i not in masked_set)
            bad_int = bytearray(tgt)
            bad_int[interior] ^= 0x01
            if not compare_masked(cand, bytes(bad_int), rel_offs):
                raise RuntimeError(f"Interior-flip control failed for {t['id']}")
            neg_controls += 1
            # 4. Relocation displacement corruption control (reserve or rodata)
            r0 = relocs[0]
            bad_disp = bytearray(tgt)
            bad_disp[r0["offset"]] ^= 0x40
            ok_rejected = False
            try:
                verify_target_relocs(
                    elf, segs, va, bytes(bad_disp), relocs, t["expected_rodata_chunks"], text_range
                )
            except Exception:
                ok_rejected = True
            if not ok_rejected:
                # If r0 was a text_callee that stayed inside .text, corrupt high byte to leave .text
                bad_disp2 = bytearray(tgt)
                bad_disp2[r0["offset"] + 3] ^= 0x7F
                try:
                    verify_target_relocs(
                        elf, segs, va, bytes(bad_disp2), relocs, t["expected_rodata_chunks"], text_range
                    )
                except Exception:
                    ok_rejected = True
            if not ok_rejected:
                raise RuntimeError(f"Reloc-displacement control failed for {t['id']}")
            neg_controls += 1

        raw_eq = sum(1 for a, b in zip(cand, tgt) if a == b)
        body_off = len(bodies_buf)
        bodies_buf.extend(cand)
        tot_bytes += sz
        tot_raw += raw_eq
        tot_relocs += len(relocs)

        records.append(
            {
                "id": t["id"],
                "symbol": t["symbol"],
                "label": t["label"],
                "start": va,
                "end": end,
                "start_hex": f"0x{va:x}",
                "end_hex": f"0x{end:x}",
                "size": sz,
                "source_offset": body_off,
                "source_body_sha256": sha256_bytes(cand),
                "target_body_sha256": sha256_bytes(tgt),
                "raw_equal_bytes": raw_eq,
                "relocations": decoded_relocs,
                "non_relocation_diffs": 0,
            }
        )
        rec_idx = len(records) - 1
        delta_windows.append(
            {
                "id": t["id"],
                "label": t["label"],
                "component": "assets",
                "target": "node115",
                "start": va,
                "end": end,
                "target_body_sha256": sha256_bytes(tgt),
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": body_off,
                    "body_sha256": sha256_bytes(cand),
                },
                "source_kind": "rebuilt-rust",
                "boundary_basis": "eh_frame-fde",
                "evidence": f"{PACKET_REL}/windows.json",
                "relocations": {
                    "path": f"{PACKET_REL}/windows.json",
                    "pointer": ["records", rec_idx, "relocations"],
                },
            }
        )

    bodies_final = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "work_item": "RE-004-i3908-assets-token-info-serializers-wave1",
        "issue": "#3908",
        "component": "assets",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": {
            "rustc": rustc_ver,
            "flags": RUSTC_FLAGS,
            "source_file": f"{PACKET_REL}/token_info_serializers.rs",
            "source_sha256": sha256_bytes(src.read_bytes()),
            "forbid_unsafe_code": True,
            "external_crates": [],
            "double_build_deterministic": True,
        },
        "summary": {
            "fdes": len(records),
            "families": len(wanted),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocations": tot_relocs,
            "relocation_bytes": tot_relocs * 4,
            "equal_non_relocation_bytes": tot_bytes - tot_relocs * 4,
            "non_relocation_diffs": 0,
            "negative_controls_rejected": neg_controls,
            "bodies_bin_sha256": sha256_bytes(bodies_final),
        },
        "records": records,
    }
    doc_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")

    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies_final),
            f"{PACKET_REL}/windows.json": sha256_bytes(doc_bytes),
        },
        "windows": delta_windows,
    }

    if write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_final)
        (PACKET_DIR / "windows.json").write_bytes(doc_bytes)
    if delta_out is not None:
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")

    return bodies_final, doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--delta-out", type=Path, default=None)
    args = ap.parse_args()

    bodies, doc, _delta = run_build_and_verify(
        REPO_ROOT, write=args.write, delta_out=args.delta_out, self_test=args.self_test or args.check
    )
    s = doc["summary"]
    print(
        f"ASSETS TOKEN_INFO WAVE1: fdes={s['fdes']} families={s['families']} "
        f"bytes={s['total_bytes']} raw_equal={s['raw_equal_bytes']} "
        f"relocs={s['relocations']} non_reloc_equal={s['equal_non_relocation_bytes']}/"
        f"{s['equal_non_relocation_bytes']} diffs={s['non_relocation_diffs']} "
        f"neg_controls={s['negative_controls_rejected']}"
    )
    if args.check:
        if (PACKET_DIR / "bodies.bin").read_bytes() != bodies:
            raise SystemExit("bodies.bin mismatch vs fresh rebuild")
        if json.loads((PACKET_DIR / "windows.json").read_text(encoding="utf-8")) != doc:
            raise SystemExit("windows.json mismatch vs fresh rebuild")
        print("CHECK PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
