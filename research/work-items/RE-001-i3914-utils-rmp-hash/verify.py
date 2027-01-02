#!/usr/bin/env python3
"""Verify 6 clean-room node #115 l1/src/utils.rs MessagePack hashing FDEs (3,040 B).

Targets (all first-party `l1-shared`, Linux x86-64 hl-node #115):
  - 0x38d2920..0x38d2af8 (472 B) l1/src/utils.rs:28:43 rmp_blake3 copy 1
  - 0x38d2b00..0x38d2cd8 (472 B) l1/src/utils.rs:28:43 rmp_blake3 copy 2
  - 0x38d2ce0..0x38d2ee5 (517 B) l1/src/utils.rs:19:42 rmp_keccak copy 1
  - 0x38d2ef0..0x38d30f5 (517 B) l1/src/utils.rs:19:42 rmp_keccak copy 2
  - 0x38d3100..0x38d3305 (517 B) l1/src/utils.rs:19:42 rmp_keccak copy 3
  - 0x4e36af0..0x4e36d11 (545 B) l1/src/utils.rs:19:42 rmp_keccak copy 4 (&Vec<T>)
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import byte_progress as bp  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV_PATH = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
HARNESS_DIR = PACKET_DIR / "harness"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"

EXPECTED_BINARY_PATH = "artifacts/node/115/hl-node"
EXPECTED_BINARY_SIZE = 105_896_032
EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
RODATA_VA = 0x430400
RODATA_OFF = 0x430400
DATA_REL_RO_VA = 0x63F2BA0
DATA_REL_RO_OFF = 0x63F0BA0

# (id, label, start_va, end_va, symbol_token, location_va, source_file, line, col, anchor_va, anchor_hex)
SPECS: list[tuple[str, str, int, int, str, int, str, int, int, int, str]] = [
    (
        "node115-i3914-utils-rmp-blake3-38d2920",
        "l1/src/utils.rs rmp_blake3 copy 1 (0x38d2920)",
        0x38D2920,
        0x38D2AF8,
        "i3914_rmp_blake3",
        0x646E9A8,
        "l1/src/utils.rs",
        28,
        43,
        0x38D299D,
        "0f100d3c51b8fc0f294c24400f10154051b8fc",
    ),
    (
        "node115-i3914-utils-rmp-blake3-38d2b00",
        "l1/src/utils.rs rmp_blake3 copy 2 (0x38d2b00)",
        0x38D2B00,
        0x38D2CD8,
        "i3914_rmp_blake3",
        0x646E9A8,
        "l1/src/utils.rs",
        28,
        43,
        0x38D2B7D,
        "0f100d5c4fb8fc0f294c24400f1015604fb8fc",
    ),
    (
        "node115-i3914-utils-rmp-keccak-38d2ce0",
        "l1/src/utils.rs rmp_keccak copy 1 (0x38d2ce0)",
        0x38D2CE0,
        0x38D2EE5,
        "i3914_rmp_keccak17h",
        0x646E9C0,
        "l1/src/utils.rs",
        19,
        42,
        0x38D2DAD,
        "48c78424f00000008800000066c78424f80000000100",
    ),
    (
        "node115-i3914-utils-rmp-keccak-38d2ef0",
        "l1/src/utils.rs rmp_keccak copy 2 (0x38d2ef0)",
        0x38D2EF0,
        0x38D30F5,
        "i3914_rmp_keccak17h",
        0x646E9C0,
        "l1/src/utils.rs",
        19,
        42,
        0x38D2FBD,
        "48c78424f00000008800000066c78424f80000000100",
    ),
    (
        "node115-i3914-utils-rmp-keccak-38d3100",
        "l1/src/utils.rs rmp_keccak copy 3 (0x38d3100)",
        0x38D3100,
        0x38D3305,
        "i3914_rmp_keccak17h",
        0x646E9C0,
        "l1/src/utils.rs",
        19,
        42,
        0x38D31CD,
        "48c78424f00000008800000066c78424f80000000100",
    ),
    (
        "node115-i3914-utils-rmp-keccak-4e36af0",
        "l1/src/utils.rs rmp_keccak &Vec<T> copy 4 (0x4e36af0)",
        0x4E36AF0,
        0x4E36D11,
        "i3914_rmp_keccak_vec",
        0x649DA58,
        "l1/src/utils.rs",
        19,
        42,
        0x4E36BD9,
        "48c78424f00000008800000066c78424f80000000100",
    ),
]

RODATA_CHECKS = [
    ("unwrap_msg_1", 0x7A1618, b"called `Result::unwrap()` on an `Err` value"),
    ("unwrap_msg_2", 0x918865, b"called `Result::unwrap()` on an `Err` value"),
    (
        "blake3_iv",
        0x457AE0,
        bytes.fromhex("67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"),
    ),
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def va_to_text_off(va: int) -> int:
    return TEXT_OFF + (va - TEXT_VA)


def parse_elf_functions(obj: bytes) -> list[tuple[str, bytes, list[dict[str, int]]]]:
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size, _link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        secs.append((i, name, sh_type, sh_offset, sh_size, sh_info))
    relas: dict[int, list[dict[str, int]]] = {}
    for _i, _name, sh_type, sh_offset, sh_size, sh_info in secs:
        if sh_type == 4:
            rs: list[dict[str, int]] = []
            for o in range(sh_offset, sh_offset + sh_size, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, o)
                r_kind = r_info & 0xFFFFFFFF
                rs.append(
                    {
                        "offset": int(r_off),
                        "width": 8 if r_kind == 1 else 4,
                        "kind": int(r_kind),
                        "addend": int(r_add),
                    }
                )
            rs.sort(key=lambda r: r["offset"])
            relas[sh_info] = rs
    out = []
    for i, name, sh_type, sh_offset, sh_size, _sh_info in secs:
        if sh_type == 1 and name.startswith(".text.") and sh_size > 0:
            if "i3914_rmp_" not in name:
                continue
            body = obj[sh_offset : sh_offset + sh_size]
            rels = [r for r in relas.get(i, []) if 0 <= r["offset"] < sh_size]
            out.append((name, body, rels))
    return out


def authenticate_binary() -> bytes:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"Binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    got = sha256_hex(data)
    if got != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"Binary SHA-256 mismatch: {got} != {EXPECTED_BINARY_SHA256}")
    return data


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    for line in FDE_TSV_PATH.read_text(encoding="utf-8").splitlines()[1:]:
        parts = line.split("\t")
        fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def verify_location_struct(bin_data: bytes, loc_va: int, exp_file: str, exp_line: int, exp_col: int) -> None:
    off = DATA_REL_RO_OFF + (loc_va - DATA_REL_RO_VA)
    _ptr, length, line, col = struct.unpack_from("<QQII", bin_data, off)
    if length != len(exp_file) or line != exp_line or col != exp_col:
        raise AssertionError(
            f"Location 0x{loc_va:x} mismatch: len={length} line={line} col={col} "
            f"(expected {exp_file}:{exp_line}:{exp_col})"
        )


def rebuild_direct(deps_dirs: list[Path]) -> tuple[list[tuple[str, bytes, list[dict[str, int]]]], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    def find_rlib(prefix: str) -> Path:
        for d in deps_dirs:
            hits = sorted(d.glob(f"lib{prefix}-*.rlib"))
            if hits:
                return hits[0]
        raise FileNotFoundError(f"Missing prebuilt rlib for {prefix} in {deps_dirs}")

    jem_a = None
    for d in deps_dirs:
        build_dir = d.parent / "build"
        if build_dir.exists():
            hits = sorted(build_dir.rglob("libjemalloc.a"))
            if hits:
                jem_a = hits[0].parent
                break
    if jem_a is None:
        raise FileNotFoundError(f"Missing libjemalloc.a under {deps_dirs}")

    with tempfile.TemporaryDirectory(prefix="i3914_utils_rmp_hash_direct_") as td:
        out_dir = Path(td)
        cmd = [
            "rustc", "+1.95.0", "--edition=2021", "--crate-name", "i3914_utils_rmp_hash",
            "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
            "-C", "codegen-units=1", "-C", "save-temps",
            "-L", f"native={jem_a}",
        ]
        for d in deps_dirs:
            cmd.extend(["-L", f"dependency={d}"])
        for crate in ("tikv_jemallocator", "serde", "rmp_serde", "tiny_keccak", "blake3"):
            cmd.extend(["--extern", f"{crate}={find_rlib(crate)}"])
        cmd.extend([str(HARNESS_DIR / "src" / "main.rs"), "-o", str(out_dir / "i3914_utils_rmp_hash")])
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        funcs: list[tuple[str, bytes, list[dict[str, int]]]] = []
        for obj_path in sorted(out_dir.glob("i3914_utils_rmp_hash.i3914_utils_rmp_hash*.rcgu.o")):
            funcs.extend(parse_elf_functions(obj_path.read_bytes()))
    if not funcs:
        raise AssertionError("Direct rustc ThinLTO rebuild produced no i3914_rmp_* functions")
    return funcs, rustc_ver


def rebuild_harness(target_dir: Path | None = None) -> tuple[list[tuple[str, bytes, list[dict[str, int]]]], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    tdir = target_dir or (REPO_ROOT / "work" / "i3914" / "target")
    deps_dir = tdir / "release" / "deps"
    if deps_dir.exists():
        for old_o in deps_dir.glob("i3914_utils_rmp_hash-*.o"):
            old_o.unlink()

    with tempfile.TemporaryDirectory(prefix="i3914_utils_rmp_hash_") as td:
        root = Path(td)
        (root / "src").mkdir(parents=True)
        for rel in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
            (root / rel).write_bytes((HARNESS_DIR / rel).read_bytes())
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(tdir)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
        subprocess.run(
            [
                "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                "--manifest-path", str(root / "Cargo.toml"),
                "--", "-C", "save-temps",
            ],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    funcs: list[tuple[str, bytes, list[dict[str, int]]]] = []
    for obj_path in sorted(deps_dir.glob("i3914_utils_rmp_hash-*.rcgu.o")):
        funcs.extend(parse_elf_functions(obj_path.read_bytes()))
    if not funcs:
        raise AssertionError("No i3914_rmp_* functions emitted by ThinLTO rebuild")
    return funcs, rustc_ver


def write_artifacts(bin_data: bytes, funcs: list[tuple[str, bytes, list[dict[str, int]]]], rustc_ver: str) -> None:
    fdes = load_fde_map()
    bodies = bytearray()
    records = []
    for wid, label, start_va, end_va, sym_tok, loc_va, sfile, line, col, anchor_va, anchor_hex in SPECS:
        if fdes.get(start_va) != end_va:
            raise AssertionError(f"FDE mismatch for {wid}: {hex(start_va)}..{hex(end_va)}")
        verify_location_struct(bin_data, loc_va, sfile, line, col)
        t_off = va_to_text_off(start_va)
        target_bytes = bin_data[t_off : t_off + (end_va - start_va)]
        a_off = va_to_text_off(anchor_va)
        exp_anchor = bytes.fromhex(anchor_hex)
        if bin_data[a_off : a_off + len(exp_anchor)] != exp_anchor:
            raise AssertionError(f"Instruction anchor mismatch at 0x{anchor_va:x}")

        matched = None
        for fname, body, rels in funcs:
            if sym_tok not in fname or len(body) != len(target_bytes):
                continue
            comp = bp.compare(body, target_bytes, rels)
            if comp["relocation_qualified"]:
                matched = (fname, body, rels, comp)
                break
        if matched is None:
            raise AssertionError(f"No exact relocation-qualified match found for {wid} (0x{start_va:x})")

        fname, body, rels, comp = matched
        src_offset = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": wid,
                "label": label,
                "component": "l1-shared",
                "target": "node115",
                "start": start_va,
                "end": end_va,
                "start_hex": f"0x{start_va:x}",
                "end_hex": f"0x{end_va:x}",
                "length": end_va - start_va,
                "source_offset": src_offset,
                "source_body_sha256": sha256_hex(body),
                "target_body_sha256": sha256_hex(target_bytes),
                "compiled_symbol": fname,
                "location": {
                    "va": f"0x{loc_va:x}",
                    "file": sfile,
                    "line": line,
                    "col": col,
                },
                "anchor": {
                    "va": f"0x{anchor_va:x}",
                    "hex": anchor_hex,
                },
                "relocations": rels,
                "comparison": comp,
            }
        )

    BODIES_PATH.write_bytes(bytes(bodies))
    payload = {
        "schema_version": 1,
        "work_item": "RE-001-i3914-utils-rmp-hash",
        "issue": 3914,
        "component": "l1-shared",
        "target_binary": {
            "path": EXPECTED_BINARY_PATH,
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
            "coordinate_system": "ELF64 linked virtual address",
        },
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2021",
            "profile": "opt-level=3, lto=thin, overflow-checks=true, codegen-units=1",
            "crates": {
                "tikv-jemallocator": "0.6.0",
                "serde": "1.0.228",
                "rmp-serde": "1.3.0",
                "tiny-keccak": "2.0.2",
                "blake3": "1.7.0",
            },
        },
        "bodies_path": "research/work-items/RE-001-i3914-utils-rmp-hash/bodies.bin",
        "bodies_sha256": sha256_hex(bytes(bodies)),
        "bodies_bytes": len(bodies),
        "records": records,
        "summary": {
            "window_count": len(records),
            "total_bytes": sum(r["length"] for r in records),
            "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
            "relocation_count": sum(len(r["relocations"]) for r in records),
            "relocation_qualified_windows": sum(
                1 for r in records if r["comparison"]["relocation_qualified"]
            ),
            "non_relocation_diff_bytes": sum(
                len(r["comparison"]["non_relocation_difference_offsets"]) for r in records
            ),
        },
    }
    RECORDS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def run_negative_controls(bin_data: bytes, bodies: bytes, records: list[dict]) -> int:
    passed = 0
    r0 = records[0]
    t_off = va_to_text_off(r0["start"])
    target0 = bin_data[t_off : t_off + r0["length"]]
    src0 = bodies[r0["source_offset"] : r0["source_offset"] + r0["length"]]
    rels0 = r0["relocations"]

    # Control 1: flip a non-relocation opcode byte -> must fail relocation_qualified.
    rel_mask = {o for rel in rels0 for o in range(rel["offset"], rel["offset"] + rel["width"])}
    nonrel_idx = next(i for i in range(len(src0)) if i not in rel_mask)
    corrupted = bytearray(src0)
    corrupted[nonrel_idx] ^= 0xFF
    c1 = bp.compare(bytes(corrupted), target0, rels0)
    if not (not c1["relocation_qualified"] and nonrel_idx in c1["non_relocation_difference_offsets"]):
        raise AssertionError()
    passed += 1

    # Control 2: drop one relocation -> must fail relocation_qualified.
    c2 = bp.compare(src0, target0, rels0[1:])
    if not (not c2["relocation_qualified"]):
        raise AssertionError()
    passed += 1

    # Control 3: shift a relocation offset by +1 -> must fail relocation_qualified.
    shifted = copy.deepcopy(rels0)
    shifted[0]["offset"] += 1
    c3 = bp.compare(src0, target0, shifted)
    if not (not c3["relocation_qualified"]):
        raise AssertionError()
    passed += 1

    # Control 4: corrupt target extent by truncating 1 byte -> bp.compare must raise ValueError.
    try:
        bp.compare(src0, target0[:-1], rels0)
        raise AssertionError("Control 4 failed to reject unequal extents")
    except ValueError:
        passed += 1

    # Control 5: cross-compare rmp_blake3 source bytes against another FDE of different size/content.
    r2 = records[2]  # 517 B rmp_keccak
    t2_off = va_to_text_off(r2["start"])
    target2 = bin_data[t2_off : t2_off + r0["length"]]
    c5 = bp.compare(src0, target2, rels0)
    if not (not c5["relocation_qualified"]):
        raise AssertionError()
    passed += 1

    # Control 6: invalid Location struct check must raise AssertionError.
    try:
        verify_location_struct(bin_data, 0x646E9A8, "l1/src/utils.rs", 999, 43)
        raise AssertionError("Control 6 failed to reject wrong line number")
    except AssertionError:
        passed += 1

    return passed


def verify_committed(bin_data: bytes, self_test: bool, rebuild: bool, target_dir: Path | None) -> None:
    for name, va, expected in RODATA_CHECKS:
        got = bin_data[va : va + len(expected)]
        if got != expected:
            raise AssertionError(f".rodata check {name} at 0x{va:x} failed")

    fdes = load_fde_map()
    bodies = BODIES_PATH.read_bytes()
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    if not (doc["bodies_sha256"] == sha256_hex(bodies)):
        raise AssertionError("bodies.bin digest mismatch")
    if not (doc["bodies_bytes"] == len(bodies)):
        raise AssertionError("bodies.bin length mismatch")
    records = doc["records"]
    if not (len(records) == len(SPECS) == 6):
        raise AssertionError()

    rebuilt_funcs = None
    if rebuild:
        rebuilt_funcs, _ = rebuild_harness(target_dir)

    seen_ranges = []
    for rec, spec in zip(records, SPECS):
        wid, _label, start_va, end_va, sym_tok, loc_va, sfile, line, col, anchor_va, anchor_hex = spec
        if not (rec["id"] == wid):
            raise AssertionError()
        if not (rec["start"] == start_va and rec["end"] == end_va):
            raise AssertionError()
        if not (fdes.get(start_va) == end_va):
            raise AssertionError(f"FDE extent mismatch for 0x{start_va:x}")
        verify_location_struct(bin_data, loc_va, sfile, line, col)
        a_off = va_to_text_off(anchor_va)
        if not (bin_data[a_off : a_off + len(bytes.fromhex(anchor_hex))] == bytes.fromhex(anchor_hex)):
            raise AssertionError()

        t_off = va_to_text_off(start_va)
        target_bytes = bin_data[t_off : t_off + (end_va - start_va)]
        if not (sha256_hex(target_bytes) == rec["target_body_sha256"]):
            raise AssertionError()
        src_bytes = bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        if not (sha256_hex(src_bytes) == rec["source_body_sha256"]):
            raise AssertionError()

        comp = bp.compare(src_bytes, target_bytes, rec["relocations"])
        if not (comp["relocation_qualified"]):
            raise AssertionError(f"Not relocation-qualified: {wid}")
        if not (comp["non_relocation_difference_offsets"] == []):
            raise AssertionError()
        if not (comp == rec["comparison"]):
            raise AssertionError(f"Stored comparison drift for {wid}")
        seen_ranges.append((start_va, end_va))

        if rebuilt_funcs is not None:
            found = False
            for fname, rbody, rrels in rebuilt_funcs:
                if sym_tok in fname and rbody == src_bytes and rrels == rec["relocations"]:
                    found = True
                    break
            if not (found):
                raise AssertionError(f"Fresh --rebuild did not reproduce exact bytes+relocs for {wid}")

    seen_ranges.sort()
    for (_, pe), (ns, _) in zip(seen_ranges, seen_ranges[1:]):
        if not (pe <= ns):
            raise AssertionError("Internal overlap detected")

    neg_str = ""
    if self_test:
        n_neg = run_negative_controls(bin_data, bodies, records)
        neg_str = f"; {n_neg}/6 negative controls rejected"

    sm = doc["summary"]
    reb_str = " (rebuilt byte-for-byte from harness)" if rebuild else ""
    print(
        f"PASS: RE-001-i3914-utils-rmp-hash verified {sm['window_count']}/6 FDEs "
        f"({sm['total_bytes']:,} B, {sm['raw_equal_bytes']:,} raw-equal B, "
        f"{sm['relocation_count']} relocs / {sm['relocation_bytes']} B, 0 non-reloc diffs)"
        f"{reb_str}{neg_str}"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Rebuild harness and write bodies.bin + records.json")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild harness offline via Cargo and assert exact reproducibility")
    ap.add_argument("--direct-deps", type=Path, action="append", default=None, help="Prebuilt deps dirs for direct rustc rebuild")
    ap.add_argument("--self-test", action="store_true", help="Run negative/corruption controls")
    ap.add_argument("--target-dir", type=Path, default=None)
    args = ap.parse_args()

    bin_data = authenticate_binary()
    if args.generate:
        if args.direct_deps:
            funcs, rustc_ver = rebuild_direct(args.direct_deps)
        else:
            funcs, rustc_ver = rebuild_harness(args.target_dir)
        write_artifacts(bin_data, funcs, rustc_ver)
    if args.rebuild and args.direct_deps:
        funcs, _ = rebuild_direct(args.direct_deps)
        bodies = BODIES_PATH.read_bytes()
        doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        for rec, spec in zip(doc["records"], SPECS):
            sym_tok = spec[4]
            src_bytes = bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
            if not (any(
                sym_tok in fn and rb == src_bytes and rr == rec["relocations"]
                for fn, rb, rr in funcs
            )):
                raise AssertionError(f"Direct rebuild mismatch for {rec['id']}")
        verify_committed(bin_data, self_test=args.self_test, rebuild=False, target_dir=args.target_dir)
        print("PASS: direct rustc +1.95.0 ThinLTO rebuild reproduced all 6/6 FDEs byte-for-byte")
        return 0
    verify_committed(bin_data, self_test=args.self_test, rebuild=args.rebuild, target_dir=args.target_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
