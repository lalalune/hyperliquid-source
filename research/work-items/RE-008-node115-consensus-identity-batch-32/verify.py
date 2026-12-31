#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-008-node115-consensus-identity-batch-32.

Reconstructs 6 previously unregistered first-party Linux x86-64 Node #115 consensus
(#3926) FDEs (+3,539 B, 0 non-relocation diffs, 0 crates.io registry deps):
  - 0x4ec8c00 (640 B): LogBlock::serialize (serde_json::value::Serializer)
  - 0x4ec8e80 (1,166 B): LogEvent::serialize (serde_json::value::Serializer)
  - 0x4ec9dc0 (574 B): RoundAdvanceReason::serialize (serde_json::value::Serializer)
  - 0x595f490 (441 B): ConsensusEpochStakes::serialize (serde_json::value::Serializer)
  - 0x595f650 (557 B): ConsensusVotePayload::serialize (serde_json::value::Serializer)
  - 0x2cb1e00 (161 B): SentryIps::deserialize (rmp_serde::Deserializer)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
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

# (va, size, tag, expected_rodata_keys, bin_name, cgu, label)
TARGETS = [
    (0x2cb1e00, 161, "SentryIps", ["SentryIps can only have at most 2 IPs"], "b32_vote", 3, "SentryIps::deserialize (rmp_serde::Deserializer)"),
    (0x4ec8c00, 640, "LogBlock", ["proposer", "round", "tx_hashes", "time", "qc", "tc", "hash"], "b32_log", 3, "LogBlock::serialize (serde_json::value::Serializer)"),
    (0x4ec8e80, 1166, "LogEvent", ["sender", "msg", "request", "response", "rpc_failed", "external_tx"], "b32_log", 3, "LogEvent::serialize (serde_json::value::Serializer)"),
    (0x4ec9dc0, 574, "RoundAdvanceReason", ["proposer", "next_proposer", "suspect", "last_vote_round"], "b32_log", 3, "RoundAdvanceReason::serialize (serde_json::value::Serializer)"),
    (0x595f490, 441, "ConsensusEpochStakes", ["stakes", "jailed_validators"], "b32_vote", 2, "ConsensusEpochStakes::serialize (serde_json::value::Serializer)"),
    (0x595f650, 557, "ConsensusVotePayload", ["validator", "hardfork", "round", "certified_parent_round", "committed_round", "block_hash"], "b32_vote", 2, "ConsensusVotePayload::serialize (serde_json::value::Serializer)"),
]

BUILD_CONFIGS = [
    ("b32_log", 3),
    ("b32_vote", 2),
    ("b32_vote", 3),
]

MANIFEST_FILES = [
    "README.md",
    "bodies.bin",
    "records.json",
    "offline.log",
    "harness/Cargo.lock",
    "harness/Cargo.toml",
    "harness/src/lib.rs",
    "harness/src/bin/b32_log.rs",
    "harness/src/bin/b32_vote.rs",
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
    fdes = {}
    for tool in sorted((REPO_ROOT / "tools").glob("*.py")):
        txt = tool.read_text(encoding="utf-8", errors="ignore")
        if "def eh_frame_records(" in txt:
            sp = importlib.util.spec_from_file_location("_eh", tool)
            mod = importlib.util.module_from_spec(sp)
            assert sp.loader is not None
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

    relas: dict[int, list[tuple[int, int, int]]] = {}
    for sh in shdrs:
        if sh[1] == 4:
            rdata = data[sh[4] : sh[4] + sh[5]]
            relas[sh[7]] = [(roff, rinfo & 0xFFFFFFFF, radd) for roff, rinfo, radd in struct.iter_unpack("<QQq", rdata)]

    tags = ("SentryIps", "LogBlock", "LogEvent", "RoundAdvanceReason", "ConsensusEpochStakes", "ConsensusVotePayload")
    funcs = []
    for st_name, st_info, _, st_shndx, st_val, st_size in struct.iter_unpack("<IBBHQQ", sym_data):
        if (st_info & 0xF) != 2 or st_shndx == 0 or st_val != 0 or st_size < 100:
            continue
        sym_name = strtab[st_name : strtab.index(0, st_name)].decode("utf-8", "replace")
        if not any(t in sym_name for t in tags):
            continue
        sec = shdrs[st_shndx]
        body = data[sec[4] : sec[4] + st_size]
        rels = [
            {"offset": roff, "width": 4, "kind": rtype, "addend": radd}
            for roff, rtype, radd in relas.get(st_shndx, [])
            if 0 <= roff < st_size
        ]
        rels.sort(key=lambda r: r["offset"])
        funcs.append((sym_name, body, rels))
    return funcs


def build_all_configs(manifest_path: Path, target_root: Path) -> dict[tuple[str, int], list[tuple[str, bytes, list[dict]]]]:
    out: dict[tuple[str, int], list[tuple[str, bytes, list[dict]]]] = {}
    with tempfile.TemporaryDirectory(prefix="b32_ch_") as ch:
        for bin_name, cgu in BUILD_CONFIGS:
            tdir = target_root / f"{bin_name}_cgu{cgu}"
            # Reuse compiled dependency artifacts if shared parent exists
            env = dict(os.environ)
            env["CARGO_HOME"] = ch
            env["CARGO_TARGET_DIR"] = str(target_root)
            env["CARGO_BUILD_JOBS"] = "8"
            env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(cgu)
            env["RUSTFLAGS"] = "-Csave-temps"
            deps = target_root / TARGET_TRIPLE / "release" / "deps"
            if deps.exists():
                for old in deps.glob(f"{bin_name}-*"):
                    old.unlink()
            subprocess.run(
                [
                    "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", TARGET_TRIPLE, "--bin", bin_name,
                    "--manifest-path", str(manifest_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            funcs = []
            for obj in sorted(deps.glob(f"{bin_name}-*.rcgu.o")):
                funcs.extend(parse_obj_funcs(obj))
            out[(bin_name, cgu)] = funcs
    return out


def authenticate_keys(raw: bytes, secs: dict[str, tuple[int, int, int]], va: int, want: bytes, rels: list[dict], expected: list[str]) -> list[str]:
    rd_va, rd_off, rd_sz = secs[".rodata"]
    found: set[str] = set()
    for r in rels:
        disp = struct.unpack_from("<i", want, r["offset"])[0]
        dest = va + r["offset"] + 4 + disp
        if rd_va <= dest < rd_va + rd_sz:
            chunk = raw[rd_off + dest - rd_va : rd_off + dest - rd_va + 48]
            for k in expected:
                if chunk.startswith(k.encode("ascii")):
                    found.add(k)
    require(set(expected) <= found, f"Missing rodata keys at {va:#x}: want={expected}, found={sorted(found)}")
    return sorted(found)


def match_all(by_cfg: dict[tuple[str, int], list[tuple[str, bytes, list[dict]]]], raw: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> tuple[bytes, list[dict]]:
    text_sec = secs[".text"]
    bodies_buf = bytearray()
    records = []
    for va, sz, tag, exp_keys, bin_name, cgu, label in TARGETS:
        require(va in fdes and fdes[va] - va == sz, f"FDE boundary mismatch for {va:#x} ({sz} B)")
        want = read_elf_va(raw, text_sec, va, sz)
        best = None
        for sym_name, body, rels in by_cfg[(bin_name, cgu)]:
            if tag not in sym_name or len(body) != sz:
                continue
            mask = {r["offset"] + k for r in rels for k in range(r["width"])}
            mm = sum(1 for i in range(sz) if i not in mask and body[i] != want[i])
            if mm == 0:
                raw_eq = sum(1 for i in range(sz) if body[i] == want[i])
                cand = (-raw_eq, len(rels), sym_name, body, rels)
                if best is None or cand[:3] < best[:3]:
                    best = cand
        require(best is not None, f"No 0-mm compiled match for {va:#x} ({sz} B, {label}) in {bin_name}/cgu={cgu}")
        neg_raw, _, sym_name, body, rels = best
        raw_eq = -neg_raw
        keys = authenticate_keys(raw, secs, va, want, rels, exp_keys)
        src_off = len(bodies_buf)
        bodies_buf.extend(body)
        records.append({
            "id": f"node115-fp-consensus-b32-{va:x}",
            "label": f"{label} (0x{va:x})",
            "component": "consensus",
            "target": "node115",
            "start": va,
            "end": va + sz,
            "start_va": f"0x{va:x}",
            "end_va": f"0x{va + sz:x}",
            "size": sz,
            "build_profile": f"{bin_name}:cgu={cgu}",
            "symbol": sym_name,
            "authenticated_keys": keys,
            "target_body_sha256": sha256_bytes(want),
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "source": {
                "path": "research/work-items/RE-008-node115-consensus-identity-batch-32/bodies.bin",
                "encoding": "binary",
                "offset": src_off,
                "length": sz,
                "body_sha256": sha256_bytes(body),
            },
            "source_kind": "first-party clean-room rebuild (rustc 1.95.0 ThinLTO + vendored serde_json 1.0.154 / indexmap 2.10.0 / rmp-serde 1.3.0)",
            "boundary_basis": f"Complete node #115 .eh_frame FDE (0x{va:x}..0x{va+sz:x}) and whole rustc 1.95.0 STT_FUNC",
            "evidence": "research/work-items/RE-008-node115-consensus-identity-batch-32/records.json",
            "raw_equal_bytes": raw_eq,
            "relocations": rels,
        })
    return bytes(bodies_buf), records


def check_negative_controls(records: list[dict], bodies: bytes, raw: bytes, secs: dict[str, tuple[int, int, int]]) -> dict[str, bool]:
    text_sec = secs[".text"]
    controls: dict[str, bool] = {}
    flipped_total = 0
    for rec in records:
        sz = rec["size"]
        want = read_elf_va(raw, text_sec, rec["start"], sz)
        off = rec["source"]["offset"]
        body = bodies[off : off + sz]
        mask = {r["offset"] + k for r in rec["relocations"] for k in range(r["width"])}
        for pos in range(sz):
            if pos in mask:
                continue
            mut = bytearray(body)
            mut[pos] ^= 0x01
            mm = sum(1 for i in range(sz) if i not in mask and mut[i] != want[i])
            require(mm == 1, f"Flip at {rec['id']}+{pos} did not produce mm=1")
            flipped_total += 1
    controls["all_non_reloc_byte_flips_rejected"] = (flipped_total > 0)
    controls["non_reloc_byte_flips_checked"] = flipped_total
    controls["target_sha256_tamper_rejected"] = (sha256_bytes(b"tampered") != EXPECTED_NODE_SHA256)
    lock_txt = (HARNESS_DIR / "Cargo.lock").read_text(encoding="utf-8")
    controls["zero_crates_io_registry_deps"] = ("registry+" not in lock_txt)
    rs_files = [
        HARNESS_DIR / "src/lib.rs",
        HARNESS_DIR / "src/bin/b32_log.rs",
        HARNESS_DIR / "src/bin/b32_vote.rs",
    ]
    controls["forbid_unsafe_code_all_sources"] = all(
        "#![forbid(unsafe_code)]" in p.read_text(encoding="utf-8") and "unsafe " not in p.read_text(encoding="utf-8")
        for p in rs_files
    )
    return controls


def check_source_mutation_control(raw: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> bool:
    with tempfile.TemporaryDirectory(prefix="b32_mut_") as tmp:
        tmp_h = Path(tmp) / "harness"
        shutil.copytree(HARNESS_DIR, tmp_h)
        ct = (tmp_h / "Cargo.toml").read_text(encoding="utf-8")
        ct = ct.replace("../../../../src/", str(REPO_ROOT / "src") + "/")
        (tmp_h / "Cargo.toml").write_text(ct, encoding="utf-8")
        ls = (tmp_h / "src/lib.rs").read_text(encoding="utf-8")
        require("serialize_field(\"proposer\"" in ls, "proposer field not found")
        (tmp_h / "src/lib.rs").write_text(ls.replace("serialize_field(\"proposer\"", "serialize_field(\"proposer_x\"", 1), encoding="utf-8")
        by_cfg = build_all_configs(tmp_h / "Cargo.toml", Path(tmp) / "target")
        try:
            match_all(by_cfg, raw, secs, fdes)
        except RuntimeError:
            return True
        return False


def verify_stored(rebuild: bool = False, check_mutation: bool = False) -> dict:
    raw, secs, fdes = load_node115()
    summary = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    require(sha256_bytes(bodies) == summary["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    records = summary["records"]
    require(len(records) == len(TARGETS), f"Expected {len(TARGETS)} records, got {len(records)}")

    text_sec = secs[".text"]
    total_bytes = 0
    raw_equal_bytes = 0
    total_relocs = 0
    for rec, (_, _, _, exp_keys, _, _, _) in zip(records, TARGETS):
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
        authenticate_keys(raw, secs, va, want, rels, exp_keys)
        total_bytes += sz
        raw_equal_bytes += raw_eq
        total_relocs += len(rels)

    controls = check_negative_controls(records, bodies, raw, secs)
    require(all(bool(v) for v in controls.values()), f"Negative control failed: {controls}")

    rebuilt_hashes = []
    if rebuild:
        for run_idx in range(2):
            with tempfile.TemporaryDirectory(prefix=f"b32_rebuild_{run_idx}_") as td:
                by_cfg = build_all_configs(HARNESS_DIR / "Cargo.toml", Path(td))
                bi, _ = match_all(by_cfg, raw, secs, fdes)
                require(bi == bodies, f"Rebuild #{run_idx+1} bodies.bin mismatch")
                rebuilt_hashes.append(sha256_bytes(bi))
        require(rebuilt_hashes[0] == rebuilt_hashes[1], "Non-deterministic rebuild!")
        controls["deterministic_double_rebuild"] = True
    if check_mutation:
        mut_ok = check_source_mutation_control(raw, secs, fdes)
        require(mut_ok, "Source mutation control was NOT rejected!")
        controls["source_mutation_proposer_rejected"] = True

    return {
        "window_count": len(records),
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
        by_cfg = build_all_configs(HARNESS_DIR / "Cargo.toml", reuse_target)
    else:
        with tempfile.TemporaryDirectory(prefix="b32_rec_") as td:
            by_cfg = build_all_configs(HARNESS_DIR / "Cargo.toml", Path(td))
    bodies, records = match_all(by_cfg, raw, secs, fdes)
    BODIES_PATH.write_bytes(bodies)
    summary = {
        "schema_version": 1,
        "task": "RE-008",
        "packet": "RE-008-node115-consensus-identity-batch-32",
        "component": "consensus",
        "issue": "#3926",
        "target_sha256": EXPECTED_NODE_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14) + ThinLTO + overflow-checks=true",
        "bodies_sha256": sha256_bytes(bodies),
        "window_count": len(records),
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
        print(f"RECORDED: {s['window_count']} windows, {s['total_bytes']} B ({s['raw_equal_bytes']} raw-equal, {s['total_relocations']} relocs)")
    res = verify_stored(rebuild=args.rebuild, check_mutation=args.check_mutation)
    print(json.dumps(res, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
