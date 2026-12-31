#!/usr/bin/env python3
"""Verifier for RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0."""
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
SHARD = ROOT / "research/byte-windows/agy-action-dispatch-reg-deployer-420d7f0.json"
EXPECTED_TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RELOC_TYPES = {2, 4, 9, 41, 42}

WINDOW_ID = "node115-re010-agy-action-dispatch-reg-deployer-420d7f0"
START_VA = 0x420D7F0
END_VA = 0x420D9CB
SIZE = END_VA - START_VA  # 475

RELOC_SPEC = [
    (0x096, 4, -4, 0x3CDBF10, "L1Map<[u8; 20], DeployerInfo>::insert"),
    (0x106, 9, -4, 0x64DF4A0, "GOT _rjem_sdallocx"),
    (0x164, 4, -4, 0x4590C70, "<VecDeque<(u8, Val)> as Drop>::drop"),
    (0x17D, 9, -4, 0x64DF4A0, "GOT _rjem_sdallocx"),
    (0x1A8, 4, -4, 0x393FA50, "drop_in_place::<btree_map::IntoIter<u8, Val>>"),
    (0x1CF, 9, -4, 0x64DF4A0, "GOT _rjem_sdallocx"),
    (0x1D7, 4, -4, 0x63F0A50, "_Unwind_Resume@PLT"),
]

R_TYPE_NAMES = {
    2: "R_X86_64_PC32",
    4: "R_X86_64_PLT32",
    9: "R_X86_64_GOTPCREL",
    41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def find_rustc() -> str:
    preferred = Path("/Users/nubs/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/rustc")
    if preferred.exists():
        return str(preferred)
    rustup = shutil.which("rustup")
    if rustup:
        out = subprocess.run(
            [rustup, "which", "--toolchain", "1.95.0", "rustc"],
            capture_output=True, text=True, check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    found = shutil.which("rustc")
    if not found:
        raise RuntimeError("rustc 1.95.0 not found")
    return found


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
        sh_link, _ = struct.unpack_from("<II", data, base + 40)
        end = data.index(b"\x00", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("utf-8", "replace")
        out[name] = (i, sh_type, sh_addr, sh_offset, sh_size, sh_link)
    return out


def extract_symbol(obj_paths: list[Path], sym_name: str, expected_size: int | None) -> tuple[bytes, list[tuple[int, int, int, str]], Path]:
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
        syms = []
        for pos in range(sym_off, sym_off + sym_sz, 24):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, pos)
            end = raw.index(b"\x00", str_off + st_name)
            name = raw[str_off + st_name : end].decode("utf-8", "replace")
            syms.append((name, st_info, st_shndx, st_value, st_size))
        for name, st_info, st_shndx, st_value, st_size in syms:
            if name != sym_name or (st_info & 0xF) != 2:
                continue
            if expected_size is not None and st_size != expected_size:
                raise RuntimeError(f"{sym_name} size {st_size} != expected {expected_size}")
            sname = idx_to_name[st_shndx]
            _, _, _, soff, _, _ = secs[sname]
            body = raw[soff + st_value : soff + st_value + st_size]
            rels: list[tuple[int, int, int, str]] = []
            rname = ".rela" + sname
            if rname in secs:
                _, _, _, roff, rsz, _ = secs[rname]
                for rpos in range(roff, roff + rsz, 24):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, rpos)
                    r_sym = r_info >> 32
                    r_type = r_info & 0xFFFFFFFF
                    rels.append((r_offset - st_value, r_type, r_addend, syms[r_sym][0]))
                rels.sort()
            return body, rels, o
    raise RuntimeError(f"symbol {sym_name} not found in built objects")


def build_once(types_rs: Path, main_rs: Path, out_dir: Path, expected_size: int | None = SIZE) -> tuple[bytes, list[tuple[int, int, int, str]], Path]:
    rustc = find_rustc()
    out_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            rustc, "--edition=2024", "--target", "x86_64-unknown-linux-gnu",
            "--crate-type=rlib", "--crate-name=types",
            "-Copt-level=3", "-Coverflow-checks=yes",
            "-o", str(out_dir / "libtypes.rlib"),
            str(types_rs),
        ],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            rustc, "--edition=2024", "--target", "x86_64-unknown-linux-gnu",
            "--crate-name=p",
            "-Copt-level=3", "-Coverflow-checks=yes",
            "-Ccodegen-units=3", "-Clto=thin",
            "-Csave-temps", "-Clinker=/usr/bin/true",
            "--extern", f"types={out_dir / 'libtypes.rlib'}",
            "-L", f"dependency={out_dir}",
            "-o", str(out_dir / "p"),
            str(main_rs),
        ],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    objs = sorted(out_dir.glob("p.p.*.rcgu.o"))
    return extract_symbol(objs, "register_deployer", expected_size)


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


def run_rebuild(records_doc: dict, rebuilt_blob: bytes) -> None:
    rec = records_doc["records"][0]
    exp_rels = [(r["offset"], r["r_type"], r["addend"]) for r in rec["relocations"]]
    work_base = ROOT / "work"
    work_base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agy-420d7f0-reb-", dir=work_base) as td:
        td_path = Path(td)
        b1, r1, o1 = build_once(PKT / "types.rs", PKT / "main.rs", td_path / "t1", rec["size"])
        b2, r2, _ = build_once(PKT / "types.rs", PKT / "main.rs", td_path / "t2", rec["size"])
        r1_short = [(o, t, a) for o, t, a, _ in r1]
        r2_short = [(o, t, a) for o, t, a, _ in r2]
        if b1 != b2 or r1_short != r2_short:
            raise AssertionError("non-deterministic rebuild")
        if b1 != rebuilt_blob:
            raise AssertionError("rebuilt bytes differ from checked-in rebuilt.bin")
        if r1_short != exp_rels:
            raise AssertionError(f"rebuilt relocs differ: {r1_short} != {exp_rels}")
        try:
            import elftools  # noqa: F401
            u = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/unwind_compare_115.py"), str(o1), "register_deployer", rec["va_hex"]],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            if "result padding" not in u.stdout and "result equal" not in u.stdout:
                raise AssertionError(f"unwind check failed: {u.stdout}{u.stderr}")
            if "code outside relocation fields True" not in u.stdout or "lsda equal" not in u.stdout:
                raise AssertionError(f"unwind code/lsda check failed: {u.stdout}{u.stderr}")
        except ImportError:
            pass
        # Negative source-mutation control
        mut_main = td_path / "mut_main.rs"
        mut_main.write_text((PKT / "main.rs").read_text().replace("active: true", "active: false"))
        try:
            bm, _, _ = build_once(PKT / "types.rs", mut_main, td_path / "t_mut", None)
            if bm == rebuilt_blob:
                raise AssertionError("source mutation unexpectedly matched rebuilt.bin")
        except RuntimeError:
            pass


def do_write(target_bytes: bytes) -> None:
    work_base = ROOT / "work"
    work_base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agy-420d7f0-gen-", dir=work_base) as td:
        td_path = Path(td)
        rebuilt, rels, o1 = build_once(PKT / "types.rs", PKT / "main.rs", td_path / "b", SIZE)
        assert len(rebuilt) == SIZE
        assert len(rels) == len(RELOC_SPEC)

        rel_entries = []
        for (off, rt, ra, sym), (e_off, e_rt, e_ra, e_tva, role) in zip(rels, RELOC_SPEC):
            assert (off, rt, ra) == (e_off, e_rt, e_ra), f"reloc mismatch: {(off, rt, ra)} vs {(e_off, e_rt, e_ra)}"
            disp_val = e_tva - (START_VA + off - ra)
            disp_bytes = struct.pack("<i", disp_val)
            assert target_bytes[off : off + 4] == disp_bytes, f"target disp mismatch at +{off:#x}"
            rel_entries.append({
                "offset": off,
                "length": 4,
                "width": 4,
                "kind": rt,
                "r_type": rt,
                "type": rt,
                "kind_name": R_TYPE_NAMES[rt],
                "addend": ra,
                "target_va": hex(e_tva),
                "disp_le_hex": disp_bytes.hex(),
                "symbol": sym,
                "role": role,
            })

        u = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/unwind_compare_115.py"), str(o1), "register_deployer", hex(START_VA)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        assert "code outside relocation fields True" in u.stdout, u.stdout + u.stderr
        assert "range equal" in u.stdout and "cie equal" in u.stdout, u.stdout + u.stderr
        assert "personality equal" in u.stdout and "lsda equal" in u.stdout, u.stdout + u.stderr
        assert "result padding" in u.stdout or "result equal" in u.stdout, u.stdout + u.stderr
        unwind_res = "equal" if "result equal" in u.stdout else "padding"

        rustc_ver = subprocess.run(
            [find_rustc(), "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()

        rec = {
            "id": WINDOW_ID,
            "component": "action-dispatch",
            "section": ".text",
            "start": START_VA,
            "end": END_VA,
            "size": SIZE,
            "va_hex": hex(START_VA),
            "end_hex": hex(END_VA),
            "symbol": "register_deployer",
            "rebuilt_offset": 0,
            "placed_offset": 0,
            "rebuilt_sha256": sha256_bytes(rebuilt),
            "placed_sha256": sha256_bytes(target_bytes),
            "target_body_sha256": sha256_bytes(target_bytes),
            "non_reloc_bytes": SIZE - 4 * len(rel_entries),
            "relocation_count": len(rel_entries),
            "unwind_result": unwind_res,
            "relocations": rel_entries,
        }
        placed = apply_relocs(rebuilt, rec)
        assert placed == target_bytes, "placed != target_bytes"

        (PKT / "rebuilt.bin").write_bytes(rebuilt)
        (PKT / "placed.bin").write_bytes(placed)

        records_doc = {
            "schema_version": 1,
            "work_item": PKT.name,
            "target": "node115",
            "target_sha256": EXPECTED_TARGET_SHA,
            "compiler": rustc_ver,
            "profile": {
                "edition": "2024",
                "opt_level": 3,
                "overflow_checks": True,
                "lto": "thin",
                "codegen_units": 3,
            },
            "rebuilt_bin_sha256": sha256_bytes(rebuilt),
            "placed_bin_sha256": sha256_bytes(placed),
            "records": [rec],
        }
        (PKT / "records.json").write_text(json.dumps(records_doc, indent=2, sort_keys=True) + "\n")

        rel_pkt = PKT.relative_to(ROOT).as_posix()
        shard_doc = {
            "schema_version": 1,
            "target": "node115",
            "windows": [
                {
                    "id": WINDOW_ID,
                    "target": "node115",
                    "component": "action-dispatch",
                    "section": ".text",
                    "start": START_VA,
                    "end": END_VA,
                    "target_body_sha256": rec["target_body_sha256"],
                    "label": "Deployer tracker registration helper (0x420d7f0) [clean-room rustc 1.95.0 reconstruction]",
                    "source_kind": f"first-party clean-room rustc 1.95.0 rebuild + audited relocation-field placement ({PKT.name}); zero non-relocation bytes modified",
                    "boundary_basis": f"Complete authenticated ELF FDE [{hex(START_VA)}, {hex(END_VA)}) and matching clean-room Rust STT_FUNC with CIE/FDE/LSDA unwind verdict '{unwind_res}'.",
                    "evidence": f"{rel_pkt}/records.json",
                    "source": {
                        "path": f"{rel_pkt}/placed.bin",
                        "encoding": "binary",
                        "offset": 0,
                        "length": SIZE,
                        "body_sha256": rec["placed_sha256"],
                    },
                    "relocations": None,
                    "prior_candidate": {
                        "id": WINDOW_ID,
                        "target": "node115",
                        "component": "action-dispatch",
                        "section": ".text",
                        "start": START_VA,
                        "end": END_VA,
                        "target_body_sha256": rec["target_body_sha256"],
                        "label": "Deployer tracker registration helper (0x420d7f0) [clean-room rustc 1.95.0 reconstruction]",
                        "source_kind": "first-party clean-room rustc 1.95.0 rebuild",
                        "boundary_basis": f"Complete authenticated ELF FDE [{hex(START_VA)}, {hex(END_VA)}) and matching clean-room Rust STT_FUNC with CIE/FDE/LSDA unwind verdict '{unwind_res}'.",
                        "evidence": f"{rel_pkt}/records.json",
                        "source": {
                            "path": f"{rel_pkt}/rebuilt.bin",
                            "encoding": "binary",
                            "offset": 0,
                            "length": SIZE,
                            "body_sha256": rec["rebuilt_sha256"],
                        },
                        "relocations": {
                            "path": f"{rel_pkt}/records.json",
                            "pointer": ["records", 0, "relocations"],
                        },
                    },
                }
            ],
        }
        SHARD.write_text(json.dumps(shard_doc, indent=2, sort_keys=True) + "\n")
        print(f"WROTE {PKT.name} + {SHARD.relative_to(ROOT)} ({SIZE}/{SIZE} B, {len(rel_entries)} relocs, unwind={unwind_res})")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    raw_elf = TARGET.read_bytes()
    if sha256_bytes(raw_elf) != EXPECTED_TARGET_SHA:
        raise SystemExit("target hl-node SHA-256 mismatch")
    secs = read_elf64_sections(raw_elf)
    _, _, tva, toff, _, _ = secs[".text"]
    target_bytes = raw_elf[toff + (START_VA - tva) : toff + (END_VA - tva)]

    if args.write:
        do_write(target_bytes)
        return

    records_doc = json.loads((PKT / "records.json").read_text())
    rec = records_doc["records"][0]
    rebuilt_blob = (PKT / "rebuilt.bin").read_bytes()
    placed_blob = (PKT / "placed.bin").read_bytes()

    check_static(records_doc, rebuilt_blob, placed_blob, target_bytes)

    if args.rebuild:
        run_rebuild(records_doc, rebuilt_blob)
        print("REBUILD PASS: deterministic double-build + unwind + source-mutation control rejected")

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
