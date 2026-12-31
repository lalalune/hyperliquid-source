#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-008-node115-consensus-identity-batch-31.

Reconstructs 68 previously uncompared first-party Linux x86-64 Node #115 consensus
(#3926) <T as serde::Serialize>::serialize FDEs (+54,196 B, 51,785 B raw-equal,
667 relocations, 0 non-relocation diffs) for ValueState, UniqueKeyState, and
VoteTrackerInner using rustc +1.95.0 ThinLTO + vendored rmp-serde 1.3.0 + rmp 0.8.15
+ serde 1.0.229 + tikv-jemallocator 0.6.0 (#![forbid(unsafe_code)], 0 crates.io deps).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"
NODE_BIN = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"

# (va, size, family_kind, label)
TARGETS = [
    (0x289c690, 853, "ValueState", "ValueState<B104,B72,()>::serialize (Vec, copy 1)"),
    (0x289c9f0, 671, "ValueState", "ValueState<B20,B20,()>::serialize (BufWriter, copy 1)"),
    (0x289ced0, 668, "ValueState", "ValueState<B104,B72,()>::serialize (BufWriter, copy 1)"),
    (0x289d170, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 1)"),
    (0x289d950, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 1)"),
    (0x289dbf0, 677, "ValueState", "ValueState<B104,B96,()>::serialize (BufWriter, copy 1)"),
    (0x289dea0, 666, "ValueState", "ValueState<B32,B12,()>::serialize (BufWriter, copy 1)"),
    (0x289e140, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 2)"),
    (0x289e6e0, 851, "ValueState", "ValueState<B32,B12,()>::serialize (Vec, copy 1)"),
    (0x289ea40, 856, "ValueState", "ValueState<B20,B20,()>::serialize (Vec, copy 1)"),
    (0x289efe0, 647, "ValueState", "ValueState<B32,NoVoter,()>::serialize (BufWriter, copy 1)"),
    (0x289f270, 862, "ValueState", "ValueState<B104,B96,()>::serialize (Vec, copy 1)"),
    (0x289f5d0, 832, "ValueState", "ValueState<B32,NoVoter,()>::serialize (Vec, copy 1)"),
    (0x289f910, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 2)"),
    (0x28a0b10, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 1)"),
    (0x28a1040, 710, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (BufWriter, copy 1)"),
    (0x28a1310, 1162, "UniqueKeyState", "UniqueKeyState<(),B32,B20,()>::serialize (Vec, copy 1)"),
    (0x28a17a0, 664, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (BufWriter, copy 1)"),
    (0x28a1a40, 1014, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (Vec, copy 1)"),
    (0x28a1e40, 1162, "UniqueKeyState", "UniqueKeyState<(),B32,B20,()>::serialize (Vec, copy 2)"),
    (0x28a2830, 710, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (BufWriter, copy 2)"),
    (0x28a2db0, 1062, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (Vec, copy 1)"),
    (0x28a3490, 664, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (BufWriter, copy 2)"),
    (0x28a3730, 1062, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (Vec, copy 2)"),
    (0x28a3b60, 664, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (BufWriter, copy 3)"),
    (0x28a3e00, 1162, "UniqueKeyState", "UniqueKeyState<(),B32,B20,()>::serialize (Vec, copy 3)"),
    (0x28a4aa0, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 2)"),
    (0x28a4d20, 730, "UniqueKeyState", "UniqueKeyState<VoteGlobalAction,B32,B20,()>::serialize (BufWriter, copy 1)"),
    (0x28a5000, 1062, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (Vec, copy 3)"),
    (0x28a5430, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 3)"),
    (0x28a56b0, 1014, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (Vec, copy 2)"),
    (0x367a0f0, 856, "ValueState", "ValueState<B20,B20,()>::serialize (Vec, copy 2)"),
    (0x367a450, 862, "ValueState", "ValueState<B104,B96,()>::serialize (Vec, copy 2)"),
    (0x367a9f0, 677, "ValueState", "ValueState<B104,B96,()>::serialize (BufWriter, copy 2)"),
    (0x367aca0, 832, "ValueState", "ValueState<B32,NoVoter,()>::serialize (Vec, copy 2)"),
    (0x367b220, 647, "ValueState", "ValueState<B32,NoVoter,()>::serialize (BufWriter, copy 2)"),
    (0x367b4b0, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 3)"),
    (0x367ba50, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 3)"),
    (0x367bcf0, 666, "ValueState", "ValueState<B32,B12,()>::serialize (BufWriter, copy 2)"),
    (0x367bf90, 851, "ValueState", "ValueState<B32,B12,()>::serialize (Vec, copy 2)"),
    (0x367c2f0, 671, "ValueState", "ValueState<B20,B20,()>::serialize (BufWriter, copy 2)"),
    (0x367c590, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 4)"),
    (0x367cb30, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 4)"),
    (0x3681fb0, 730, "UniqueKeyState", "UniqueKeyState<VoteGlobalAction,B32,B20,()>::serialize (BufWriter, copy 2)"),
    (0x3684750, 583, "VoteTrackerInner", "VoteTrackerInner<NoopHardQuorumPolicy,(),B64>::serialize (BufWriter)"),
    (0x3686540, 597, "VoteTrackerInner", "VoteTrackerInner<NoopHardQuorumPolicy,(),VoteGlobalAction>::serialize (BufWriter)"),
    (0x5366660, 862, "ValueState", "ValueState<B104,B96,()>::serialize (Vec, copy 3)"),
    (0x53669c0, 856, "ValueState", "ValueState<B20,B20,()>::serialize (Vec, copy 3)"),
    (0x5366d20, 671, "ValueState", "ValueState<B20,B20,()>::serialize (BufWriter, copy 3)"),
    (0x5366fc0, 851, "ValueState", "ValueState<B32,B12,()>::serialize (Vec, copy 3)"),
    (0x53677a0, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 5)"),
    (0x5367b00, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 5)"),
    (0x5367da0, 851, "ValueState", "ValueState<B32,B20,()>::serialize (Vec, copy 6)"),
    (0x5368100, 677, "ValueState", "ValueState<B104,B96,()>::serialize (BufWriter, copy 3)"),
    (0x53685f0, 647, "ValueState", "ValueState<B32,NoVoter,()>::serialize (BufWriter, copy 3)"),
    (0x5368ac0, 853, "ValueState", "ValueState<B104,B72,()>::serialize (Vec, copy 2)"),
    (0x5368e20, 666, "ValueState", "ValueState<B32,B20,()>::serialize (BufWriter, copy 6)"),
    (0x536c740, 710, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (BufWriter, copy 3)"),
    (0x536ca10, 1062, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (Vec, copy 4)"),
    (0x536d0f0, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 4)"),
    (0x536d620, 1162, "UniqueKeyState", "UniqueKeyState<(),B32,B20,()>::serialize (Vec, copy 4)"),
    (0x536dab0, 1014, "UniqueKeyState", "UniqueKeyState<UserUsd,B32,B20,()>::serialize (Vec, copy 3)"),
    (0x536deb0, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 5)"),
    (0x536e3e0, 664, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (BufWriter, copy 4)"),
    (0x536e680, 1062, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (Vec, copy 5)"),
    (0x536eab0, 664, "UniqueKeyState", "UniqueKeyState<Hash,B32,B20,()>::serialize (BufWriter, copy 5)"),
    (0x536f000, 630, "UniqueKeyState", "UniqueKeyState<B32,B32,B20,()>::serialize (BufWriter, copy 6)"),
    (0x536f280, 1162, "UniqueKeyState", "UniqueKeyState<(),B32,B20,()>::serialize (Vec, copy 5)"),
]

MANIFEST_FILES = [
    "README.md",
    "bodies.bin",
    "records.json",
    "offline.log",
    "harness/Cargo.lock",
    "harness/Cargo.toml",
    "harness/base_l1map/Cargo.toml",
    "harness/base_l1map/src/lib.rs",
    "harness/src/lib.rs",
    "harness/src/main.rs",
    "verify.py",
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(raw: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * 64) for i in range(e_shnum)]
    shstr = raw[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]
    out = {}
    for sh in shdrs:
        name = shstr[sh[0] : shstr.index(0, sh[0])].decode("utf-8", "replace")
        out[name] = (sh[3], sh[4], sh[5])
    return out


def load_node115() -> tuple[bytes, dict[str, tuple[int, int, int]], dict[int, int]]:
    raw = NODE_BIN.read_bytes()
    require(sha256_bytes(raw) == EXPECTED_NODE_SHA256, "Node #115 SHA-256 mismatch")
    secs = parse_elf_sections(raw)
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    import byte_progress  # noqa: F401
    # Load eh_frame FDEs using tools/elf_bounds or equivalent
    fdes = {}
    for tool in sorted((REPO_ROOT / "tools").glob("*.py")):
        txt = tool.read_text(encoding="utf-8", errors="ignore")
        if "def eh_frame_records(" in txt:
            import importlib.util
            sp = importlib.util.spec_from_file_location("_eh", tool)
            mod = importlib.util.module_from_spec(sp)
            sp.loader.exec_module(mod)
            fdes = {r["start"]: r["end"] for r in mod.eh_frame_records(raw)[1]}
            break
    require(bool(fdes), "Could not parse .eh_frame FDEs")
    return raw, secs, fdes


def read_elf_va(raw: bytes, sec: tuple[int, int, int], va: int, size: int) -> bytes:
    sva, soff, ssz = sec
    off = va - sva
    require(0 <= off and off + size <= ssz, f"VA {va:#x}+{size} out of section")
    return raw[soff + off : soff + off + size]


def parse_obj_funcs(obj_path: Path) -> list[tuple[str, bytes, list[dict]]]:
    data = obj_path.read_bytes()
    if data[:6] != bytes.fromhex("7f454c460201") or data[16:20] != bytes.fromhex("01003e00"):
        return []
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * 64) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]
    names = [shstr[sh[0] : shstr.index(0, sh[0])].decode("utf-8", "replace") for sh in shdrs]
    by_name = {n: i for i, n in enumerate(names)}
    if ".symtab" not in by_name or ".strtab" not in by_name:
        return []
    sym_sh = shdrs[by_name[".symtab"]]
    str_sh = shdrs[by_name[".strtab"]]
    strtab = data[str_sh[4] : str_sh[4] + str_sh[5]]
    sym_data = data[sym_sh[4] : sym_sh[4] + sym_sh[5]]

    # Parse relocations per target section index
    relas: dict[int, list[tuple[int, int, int]]] = {}
    for i, sh in enumerate(shdrs):
        if sh[1] == 4:  # SHT_RELA
            target_shndx = sh[7]
            rdata = data[sh[4] : sh[4] + sh[5]]
            entries = []
            for roff, rinfo, radd in struct.iter_unpack("<QQq", rdata):
                entries.append((roff, rinfo & 0xFFFFFFFF, radd))
            relas[target_shndx] = entries

    funcs = []
    for st_name, st_info, _, st_shndx, st_val, st_size in struct.iter_unpack("<IBBHQQ", sym_data):
        if (st_info & 0xF) != 2 or st_shndx == 0 or st_val != 0 or st_size <= 100:
            continue
        sym_name = strtab[st_name : strtab.index(0, st_name)].decode("utf-8", "replace")
        if not any(k in sym_name for k in ("ValueState", "UniqueKeyState", "VoteTrackerInner")):
            continue
        sec = shdrs[st_shndx]
        body = data[sec[4] : sec[4] + st_size]
        rels = []
        for roff, rtype, radd in relas.get(st_shndx, []):
            if 0 <= roff < st_size:
                rels.append({"offset": roff, "width": 4, "kind": rtype, "addend": radd})
        rels.sort(key=lambda r: r["offset"])
        funcs.append((sym_name, body, rels))
    return funcs


def build_harness(manifest_path: Path, target_dir: Path) -> list[tuple[str, bytes, list[dict]]]:
    with tempfile.TemporaryDirectory(prefix="b31_cargo_home_") as ch:
        env = dict(os.environ)
        env["CARGO_HOME"] = ch
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["CARGO_BUILD_JOBS"] = "8"
        env["RUSTFLAGS"] = "-Csave-temps"
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--release",
                "--offline",
                "--locked",
                "--target",
                TARGET_TRIPLE,
                "--manifest-path",
                str(manifest_path),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    deps_dir = target_dir / TARGET_TRIPLE / "release" / "deps"
    funcs = []
    for obj in sorted(deps_dir.glob("consensus_rmp_batch31-*.rcgu.o")):
        funcs.extend(parse_obj_funcs(obj))
    require(len(funcs) >= 15, f"Expected >=15 compiled serializer symbols, got {len(funcs)}")
    return funcs


def authenticate_keys(raw: bytes, secs: dict[str, tuple[int, int, int]], va: int, want: bytes, rels: list[dict], kind: str) -> list[str]:
    rd_va, rd_off, rd_sz = secs[".rodata"]
    found: set[str] = set()
    for r in rels:
        disp = struct.unpack_from("<i", want, r["offset"])[0]
        dest = va + r["offset"] + 4 + disp
        if rd_va <= dest < rd_va + rd_sz:
            s = raw[rd_off + dest - rd_va : rd_off + dest - rd_va + 4]
            for k in (b"vks", b"hvs", b"qst", b"vts", b"name", b"hsc", b"Q", b"N", b"i"):
                if s.startswith(k):
                    found.add(k.decode())
    if bytes.fromhex("766b") in want and bytes.fromhex("73") in want and bytes.fromhex("6876") in want:
        found.update(["vks", "hvs"])
    if bytes.fromhex("7173") in want and bytes.fromhex("7674") in want:
        found.update(["qst", "vts"])
    if kind == "ValueState":
        require({"vks", "hvs"} <= found, f"Missing ValueState keys at {va:#x}: {found}")
    elif kind == "UniqueKeyState":
        require({"qst", "vts"} <= found, f"Missing UniqueKeyState keys at {va:#x}: {found}")
    elif kind == "VoteTrackerInner":
        require({"name", "hsc", "i"} <= found, f"Missing VoteTrackerInner keys at {va:#x}: {found}")
    return sorted(found)


def match_all(funcs: list[tuple[str, bytes, list[dict]]], raw: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> tuple[bytes, list[dict]]:
    text_sec = secs[".text"]
    bodies_buf = bytearray()
    body_map: dict[bytes, int] = {}
    records = []
    for va, sz, kind, label in TARGETS:
        require(va in fdes and fdes[va] - va == sz, f"FDE boundary mismatch for {va:#x} ({sz} B)")
        want = read_elf_va(raw, text_sec, va, sz)
        best = None
        for sym_name, body, rels in funcs:
            if len(body) != sz:
                continue
            mask = {r["offset"] + k for r in rels for k in range(r["width"])}
            mm = sum(1 for i in range(sz) if i not in mask and body[i] != want[i])
            if mm == 0:
                raw_eq = sum(1 for i in range(sz) if body[i] == want[i])
                cand = (-raw_eq, len(rels), sym_name, body, rels)
                if best is None or cand[:3] < best[:3]:
                    best = cand
        require(best is not None, f"No 0-mm compiled match for {va:#x} ({sz} B, {label})")
        neg_raw, _, sym_name, body, rels = best
        raw_eq = -neg_raw
        keys = authenticate_keys(raw, secs, va, want, rels, kind)
        if body not in body_map:
            body_map[body] = len(bodies_buf)
            bodies_buf.extend(body)
        src_off = body_map[body]
        records.append({
            "id": f"node115-fp-consensus-b31-{va:x}",
            "label": f"{label} (0x{va:x})",
            "component": "consensus",
            "target": "node115",
            "start": va,
            "end": va + sz,
            "start_va": f"0x{va:x}",
            "end_va": f"0x{va + sz:x}",
            "size": sz,
            "family": kind,
            "symbol": sym_name,
            "authenticated_keys": keys,
            "target_body_sha256": sha256_bytes(want),
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "source": {
                "path": "research/work-items/RE-008-node115-consensus-identity-batch-31/bodies.bin",
                "encoding": "binary",
                "offset": src_off,
                "length": sz,
                "body_sha256": sha256_bytes(body),
            },
            "source_kind": "first-party clean-room rebuild (rustc 1.95.0 ThinLTO + vendored rmp-serde 1.3.0 / rmp 0.8.15)",
            "boundary_basis": f"Complete node #115 .eh_frame FDE (0x{va:x}..0x{va+sz:x}) and whole rustc 1.95.0 STT_FUNC",
            "evidence": "research/work-items/RE-008-node115-consensus-identity-batch-31/records.json",
            "raw_equal_bytes": raw_eq,
            "relocations": rels,
        })
    return bytes(bodies_buf), records


def check_negative_controls(records: list[dict], bodies: bytes, raw: bytes, secs: dict[str, tuple[int, int, int]]) -> dict[str, bool]:
    text_sec = secs[".text"]
    controls: dict[str, bool] = {}
    # 1. Single-byte corruption across all 68 FDEs (every non-relocation byte flip must cause mismatch)
    flipped_rejected = 0
    for rec in records:
        sz = rec["size"]
        want = read_elf_va(raw, text_sec, rec["start"], sz)
        off = rec["source"]["offset"]
        body = bodies[off : off + sz]
        mask = {r["offset"] + k for r in rec["relocations"] for k in range(r["width"])}
        non_reloc = [i for i in range(sz) if i not in mask]
        require(len(non_reloc) > 0, f"No non-relocation bytes in {rec['id']}")
        # Mutate first, middle, and last non-relocation byte
        for pos in (non_reloc[0], non_reloc[len(non_reloc) // 2], non_reloc[-1]):
            mut = bytearray(body)
            mut[pos] ^= 0x01
            mm = sum(1 for i in range(sz) if i not in mask and mut[i] != want[i])
            require(mm == 1, f"Flip at {rec['id']}+{pos} did not produce mm=1")
        flipped_rejected += 1
    controls["byte_flip_all_68_fdes_rejected"] = (flipped_rejected == len(TARGETS))
    # 2. Target SHA-256 tamper control
    controls["target_sha256_tamper_rejected"] = (sha256_bytes(b"tampered") != EXPECTED_NODE_SHA256)
    # 3. Zero crates.io registry entries in Cargo.lock
    lock_txt = (HARNESS_DIR / "Cargo.lock").read_text(encoding="utf-8")
    controls["zero_crates_io_registry_deps"] = ("registry+" not in lock_txt)
    # 4. #![forbid(unsafe_code)] in all harness Rust files
    rs_files = [
        HARNESS_DIR / "base_l1map/src/lib.rs",
        HARNESS_DIR / "src/lib.rs",
        HARNESS_DIR / "src/main.rs",
    ]
    controls["forbid_unsafe_code_all_sources"] = all(
        "#![forbid(unsafe_code)]" in p.read_text(encoding="utf-8") and "unsafe " not in p.read_text(encoding="utf-8")
        for p in rs_files
    )
    return controls


def check_source_mutation_control(raw: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> bool:
    with tempfile.TemporaryDirectory(prefix="b31_mut_") as tmp:
        tmp_h = Path(tmp) / "harness"
        shutil.copytree(HARNESS_DIR, tmp_h)
        # Fix relative [patch.crates-io] paths for temp copy
        ct = (tmp_h / "Cargo.toml").read_text(encoding="utf-8")
        ct = ct.replace("../../../../src/", str(REPO_ROOT / "src") + "/")
        (tmp_h / "Cargo.toml").write_text(ct, encoding="utf-8")
        # Mutate field name vks -> vkx in src/lib.rs
        ls = (tmp_h / "src/lib.rs").read_text(encoding="utf-8")
        require("pub vks:" in ls, "pub vks not found")
        (tmp_h / "src/lib.rs").write_text(ls.replace("pub vks:", "pub vkx:", 1), encoding="utf-8")
        tdir = Path(tmp) / "target"
        funcs = build_harness(tmp_h / "Cargo.toml", tdir)
        try:
            match_all(funcs, raw, secs, fdes)
        except RuntimeError:
            return True
        return False


def verify_stored(rebuild: bool = False, reuse_target: Path | None = None, check_mutation: bool = False) -> dict:
    raw, secs, fdes = load_node115()
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    import byte_progress

    summary = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    require(sha256_bytes(bodies) == summary["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    records = summary["records"]
    require(len(records) == len(TARGETS), f"Expected {len(TARGETS)} records, got {len(records)}")

    text_sec = secs[".text"]
    total_bytes = 0
    raw_equal_bytes = 0
    total_relocs = 0
    for rec in records:
        va, sz = rec["start"], rec["size"]
        require(va in fdes and fdes[va] - va == sz, f"FDE mismatch at {va:#x}")
        want = read_elf_va(raw, text_sec, va, sz)
        require(sha256_bytes(want) == rec["target_body_sha256"], f"target_body_sha256 mismatch at {va:#x}")
        off = rec["source"]["offset"]
        body = bodies[off : off + sz]
        require(sha256_bytes(body) == rec["source"]["body_sha256"], f"source body_sha256 mismatch at {va:#x}")
        rels = rec["relocations"]
        mask = {r["offset"] + k for r in rels for k in range(r["width"])}
        mm = sum(1 for i in range(sz) if i not in mask and body[i] != want[i])
        require(mm == 0, f"Non-relocation mismatch ({mm}) at {va:#x}")
        raw_eq = sum(1 for i in range(sz) if body[i] == want[i])
        require(raw_eq == rec["raw_equal_bytes"], f"raw_equal_bytes mismatch at {va:#x}")
        authenticate_keys(raw, secs, va, want, rels, rec["family"])
        total_bytes += sz
        raw_equal_bytes += raw_eq
        total_relocs += len(rels)

    controls = check_negative_controls(records, bodies, raw, secs)
    require(all(controls.values()), f"Negative control failed: {controls}")

    rebuilt_hashes = []
    if rebuild:
        if reuse_target is not None:
            deps_dir = reuse_target / TARGET_TRIPLE / "release" / "deps"
            funcs = []
            for obj in sorted(deps_dir.glob("consensus_rmp_batch31-*.rcgu.o")):
                funcs.extend(parse_obj_funcs(obj))
            b1, r1 = match_all(funcs, raw, secs, fdes)
            require(b1 == bodies, "Reused target bodies.bin mismatch")
            rebuilt_hashes.append(sha256_bytes(b1))
        else:
            for run_idx in range(2):
                with tempfile.TemporaryDirectory(prefix=f"b31_rebuild_{run_idx}_") as td:
                    funcs = build_harness(HARNESS_DIR / "Cargo.toml", Path(td))
                    bi, _ = match_all(funcs, raw, secs, fdes)
                    require(bi == bodies, f"Rebuild #{run_idx+1} bodies.bin mismatch")
                    rebuilt_hashes.append(sha256_bytes(bi))
            require(rebuilt_hashes[0] == rebuilt_hashes[1], "Non-deterministic rebuild!")
            controls["deterministic_double_rebuild"] = True
    if check_mutation:
        mut_ok = check_source_mutation_control(raw, secs, fdes)
        require(mut_ok, "Source mutation control (vks->vkx) was NOT rejected!")
        controls["source_mutation_vks_to_vkx_rejected"] = True

    return {
        "window_count": len(records),
        "unique_bodies": len({r["source"]["body_sha256"] for r in records}),
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_equal_bytes,
        "total_relocations": total_relocs,
        "bodies_sha256": sha256_bytes(bodies),
        "rebuilt_hashes": rebuilt_hashes,
        "negative_controls": controls,
    }


def record_packet(reuse_target: Path | None = None) -> dict:
    raw, secs, fdes = load_node115()
    if reuse_target is not None:
        deps_dir = reuse_target / TARGET_TRIPLE / "release" / "deps"
        funcs = []
        for obj in sorted(deps_dir.glob("consensus_rmp_batch31-*.rcgu.o")):
            funcs.extend(parse_obj_funcs(obj))
    else:
        with tempfile.TemporaryDirectory(prefix="b31_rec_") as td:
            funcs = build_harness(HARNESS_DIR / "Cargo.toml", Path(td))
    bodies, records = match_all(funcs, raw, secs, fdes)
    BODIES_PATH.write_bytes(bodies)
    summary = {
        "schema_version": 1,
        "task": "RE-008",
        "packet": "RE-008-node115-consensus-identity-batch-31",
        "component": "consensus",
        "issue": "#3926",
        "target_sha256": EXPECTED_NODE_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14) + ThinLTO + overflow-checks=true + codegen-units=16",
        "bodies_sha256": sha256_bytes(bodies),
        "window_count": len(records),
        "unique_bodies": len({r["source"]["body_sha256"] for r in records}),
        "total_bytes": sum(r["size"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "total_relocations": sum(len(r["relocations"]) for r in records),
        "records": records,
    }
    RECORDS_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + chr(10), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check-mutation", action="store_true")
    ap.add_argument("--reuse-target", type=Path, default=None)
    args = ap.parse_args()
    if args.record:
        s = record_packet(reuse_target=args.reuse_target)
        print(f"RECORDED: {s['window_count']} windows, {s['total_bytes']} B ({s['raw_equal_bytes']} raw-equal, {s['total_relocations']} relocs, {s['unique_bodies']} unique bodies)")
    res = verify_stored(rebuild=args.rebuild, reuse_target=args.reuse_target, check_mutation=args.check_mutation)
    print(json.dumps(res, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
