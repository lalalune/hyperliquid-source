#!/usr/bin/env python3
"""Pure-stdlib verifier for RE-010-node115-agy-action-wire-prune-fold-3914f90."""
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

ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent
TARGET = ROOT / "artifacts/node/115/hl-node"
EXPECTED_TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RELOC_TYPES = {2, 4, 9, 41, 42}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_elf64_sections(data: bytes) -> dict[str, tuple[int, int, int, int, int, int]]:
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE"
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type = struct.unpack_from("<II", data, base)
        sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQQ", data, base + 8)
        sh_link, sh_info = struct.unpack_from("<II", data, base + 40)
        end = data.index(b"\x00", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("utf-8", "replace")
        out[name] = (i, sh_type, sh_addr, sh_offset, sh_size, sh_link)
    return out


def extract_fold_from_objects(obj_paths: list[Path], expected_size: int) -> tuple[bytes, list[tuple[int, int, int]], Path, str]:
    for o in sorted(obj_paths):
        raw = o.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs = read_elf64_sections(raw)
        if ".symtab" not in secs or ".strtab" not in secs:
            continue
        _, _, _, sym_off, sym_sz, _ = secs[".symtab"]
        _, _, _, str_off, _, _ = secs[".strtab"]
        idx_to_name = {v[0]: k for k, v in secs.items()}
        for pos in range(sym_off, sym_off + sym_sz, 24):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, pos)
            if (st_info & 0xF) != 2 or st_size != expected_size:
                continue
            end = raw.index(b"\x00", str_off + st_name)
            name = raw[str_off + st_name : end].decode("utf-8", "replace")
            if "Producer9fold_with" not in name:
                continue
            sname = idx_to_name[st_shndx]
            _, _, _, soff, _, _ = secs[sname]
            body = raw[soff + st_value : soff + st_value + st_size]
            rels: list[tuple[int, int, int]] = []
            rname = ".rela" + sname
            if rname in secs:
                _, _, _, roff, rsz, _ = secs[rname]
                for rpos in range(roff, roff + rsz, 24):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, rpos)
                    r_type = r_info & 0xFFFFFFFF
                    rels.append((r_offset - st_value, r_type, r_addend))
                rels.sort()
            return body, rels, o, name
    raise RuntimeError("fold_with symbol of expected size not found in built objects")


def apply_relocs(rebuilt: bytes, rec: dict) -> bytes:
    out = bytearray(rebuilt)
    used = bytearray(len(out))
    for r in rec["relocations"]:
        off = r["offset"]
        if r["length"] != 4 or r["r_type"] not in ALLOWED_RELOC_TYPES:
            raise ValueError(f"invalid relocation {r}")
        if off < 0 or off + 4 > len(out):
            raise ValueError(f"relocation out of bounds: {off}")
        for k in range(4):
            if used[off + k]:
                raise ValueError(f"overlapping relocation at {off + k}")
            used[off + k] = 1
        disp = bytes.fromhex(r["disp_le_hex"])
        expected_va = int(r["target_va"], 16)
        calc_va = rec["start"] + off - r["addend"] + int.from_bytes(disp, "little", signed=True)
        if calc_va != expected_va:
            raise ValueError(f"reloc formula mismatch at +{off:#x}: {calc_va:#x} != {expected_va:#x}")
        out[off : off + 4] = disp
    return bytes(out)


def check_static(records_doc: dict, rebuilt_blob: bytes, placed_blob: bytes, target_bytes: bytes) -> None:
    rec = records_doc["records"][0]
    sz = rec["size"]
    sb = rebuilt_blob[rec["rebuilt_offset"] : rec["rebuilt_offset"] + sz]
    pb = placed_blob[rec["placed_offset"] : rec["placed_offset"] + sz]
    if sha256_bytes(sb) != rec["rebuilt_sha256"]:
        raise ValueError("rebuilt.bin sha256 mismatch")
    if sha256_bytes(pb) != rec["placed_sha256"]:
        raise ValueError("placed.bin sha256 mismatch")
    if sha256_bytes(target_bytes) != rec["target_body_sha256"]:
        raise ValueError("target body sha256 mismatch")
    recomputed = apply_relocs(sb, rec)
    if recomputed != pb:
        raise ValueError("recomputed placed != placed.bin")
    if pb != target_bytes:
        raise ValueError("placed.bin != target bytes")
    mask = bytearray(sz)
    for r in rec["relocations"]:
        for k in range(4):
            mask[r["offset"] + k] = 1
    for i in range(sz):
        if not mask[i] and sb[i] != target_bytes[i]:
            raise ValueError(f"non-relocation byte diff at +{i:#x}")


def run_static_controls(records_doc: dict, rebuilt_blob: bytes, placed_blob: bytes, target_bytes: bytes) -> int:
    rec = records_doc["records"][0]
    passed = 0

    def must_fail(fn) -> None:
        nonlocal passed
        try:
            fn()
        except ValueError:
            passed += 1
            return
        raise AssertionError("control unexpectedly passed")

    b1 = bytearray(rebuilt_blob)
    b1[0] ^= 0xFF
    must_fail(lambda: check_static(records_doc, bytes(b1), placed_blob, target_bytes))

    t1 = bytearray(target_bytes)
    t1[0] ^= 0x01
    must_fail(lambda: check_static(records_doc, rebuilt_blob, placed_blob, bytes(t1)))

    p1 = bytearray(placed_blob)
    p1[10] ^= 0x01
    must_fail(lambda: check_static(records_doc, rebuilt_blob, bytes(p1), target_bytes))

    d4 = json.loads(json.dumps(records_doc, sort_keys=True))
    d4["records"][0]["relocations"][0]["target_va"] = hex(int(rec["relocations"][0]["target_va"], 16) + 1)
    must_fail(lambda: check_static(d4, rebuilt_blob, placed_blob, target_bytes))

    d5 = json.loads(json.dumps(records_doc, sort_keys=True))
    d5["records"][0]["relocations"][0]["offset"] += 1
    must_fail(lambda: check_static(d5, rebuilt_blob, placed_blob, target_bytes))

    d6 = json.loads(json.dumps(records_doc, sort_keys=True))
    d6["records"][0]["relocations"][0]["r_type"] = 1
    must_fail(lambda: check_static(d6, rebuilt_blob, placed_blob, target_bytes))

    d7 = json.loads(json.dumps(records_doc, sort_keys=True))
    d7["records"][0]["relocations"] = d7["records"][0]["relocations"][1:]
    must_fail(lambda: check_static(d7, rebuilt_blob, placed_blob, target_bytes))

    return passed


def build_once(manifest_path: Path, target_dir: Path, expected_size: int) -> tuple[bytes, list[tuple[int, int, int]], Path, str]:
    env = dict(os.environ)
    empty_home = target_dir / "empty-cargo-home"
    empty_home.mkdir(parents=True, exist_ok=True)
    env["CARGO_HOME"] = str(empty_home)
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_BUILD_JOBS"] = "4"
    subprocess.run(
        [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--manifest-path", str(manifest_path),
            "--target-dir", str(target_dir),
            "--bin", "prune_fold", "--", "-Csave-temps",
        ],
        cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    objs = list((target_dir / "release/deps").glob("prune_fold*.o"))
    return extract_fold_from_objects(objs, expected_size)


def run_rebuild(records_doc: dict, rebuilt_blob: bytes) -> None:
    rec = records_doc["records"][0]
    exp_rels = [(r["offset"], r["r_type"], r["addend"]) for r in rec["relocations"]]
    work_base = ROOT / "work"
    work_base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agy-3914-reb-", dir=work_base) as td:
        td_path = Path(td)
        b1, r1, o1, sym1 = build_once(PKT / "harness/Cargo.toml", td_path / "t1", rec["size"])
        shutil.copytree(td_path / "t1", td_path / "t2")
        subprocess.run(
            ["cargo", "+1.95.0", "clean", "--offline", "--manifest-path", str(PKT / "harness/Cargo.toml"),
             "--target-dir", str(td_path / "t2"), "-p", "prune-fold-3914f90", "-p", "base_k"],
            cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        b2, r2, _, _ = build_once(PKT / "harness/Cargo.toml", td_path / "t2", rec["size"])
        if b1 != b2 or r1 != r2:
            raise AssertionError("non-deterministic rebuild")
        if b1 != rebuilt_blob:
            raise AssertionError("rebuilt bytes differ from checked-in rebuilt.bin")
        if r1 != exp_rels:
            raise AssertionError(f"rebuilt relocs differ: {r1} != {exp_rels}")
        try:
            import elftools  # noqa: F401
            u = subprocess.run(
                [sys.executable, str(ROOT / "tools/unwind_compare_115.py"), str(o1), sym1, rec["va_hex"]],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            if "result equal" not in u.stdout:
                raise AssertionError(f"unwind not equal: {u.stdout}")
        except ImportError:
            pass
        mut_dir = td_path / "mut_harness"
        shutil.copytree(PKT / "harness", mut_dir)
        ct = (mut_dir / "Cargo.toml").read_text().replace("../../../../src/", "../../../src/")
        (mut_dir / "Cargo.toml").write_text(ct)
        ms = mut_dir / "src/main.rs"
        ms.write_text(ms.read_text().replace("self.tail0 == 0", "self.tail0 == 1"))
        try:
            shutil.copytree(td_path / "t1", td_path / "t_mut")
            subprocess.run(
                ["cargo", "+1.95.0", "clean", "--offline", "--manifest-path", str(mut_dir / "Cargo.toml"),
                 "--target-dir", str(td_path / "t_mut"), "-p", "prune-fold-3914f90"],
                cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            bm, _, _, _ = build_once(mut_dir / "Cargo.toml", td_path / "t_mut", rec["size"])
            if bm == rebuilt_blob:
                raise AssertionError("source mutation unexpectedly matched rebuilt.bin")
        except RuntimeError:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    raw_elf = TARGET.read_bytes()
    if sha256_bytes(raw_elf) != EXPECTED_TARGET_SHA:
        raise SystemExit("target hl-node SHA-256 mismatch")
    secs = read_elf64_sections(raw_elf)
    _, _, tva, toff, _, _ = secs[".text"]

    records_doc = json.loads((PKT / "records.json").read_text())
    rec = records_doc["records"][0]
    target_bytes = raw_elf[toff + (rec["start"] - tva) : toff + (rec["end"] - tva)]
    rebuilt_blob = (PKT / "rebuilt.bin").read_bytes()
    placed_blob = (PKT / "placed.bin").read_bytes()

    check_static(records_doc, rebuilt_blob, placed_blob, target_bytes)

    if args.rebuild:
        run_rebuild(records_doc, rebuilt_blob)
        print("REBUILD PASS: deterministic double-build + source-mutation control rejected")

    if args.self_test:
        n_ctrl = run_static_controls(records_doc, rebuilt_blob, placed_blob, target_bytes)
        print(
            f"SELF-TEST PASS: 1 window ({rec['size']}/{rec['size']} B raw-equal, "
            f"{rec['relocation_count']} relocations audited, {n_ctrl}/7 static controls rejected)"
        )
    elif not args.rebuild:
        print(f"CHECK PASS: 1 window ({rec['size']}/{rec['size']} B raw-equal, {rec['relocation_count']} relocations audited)")


if __name__ == "__main__":
    main()
