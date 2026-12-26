#!/usr/bin/env python3
"""Deterministic clean-room verifier for RE-009-i3923-abci-large-structs-wave11.

Compiles large_structs_wave11.rs (#![forbid(unsafe_code)], zero external Cargo deps)
with rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu --crate-type=lib -C opt-level=3 -C overflow-checks=true
and verifies all 8 unregistered first-party Node #115 abci 3rd-writer struct serializer FDEs (6,813 B)
at zero non-relocation byte diffs with deterministic double-build & 6 negative controls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
NODE_BIN = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST_SRC = PACKET_DIR / "large_structs_wave11.rs"
TARGETS_PATH = PACKET_DIR / "targets.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

RUSTC_FLAGS = [
    "--edition=2021",
    "--target=x86_64-unknown-linux-gnu",
    "--crate-type=lib",
    "--crate-name=abci_large_structs_w11",
    "-C", "opt-level=3",
    "-C", "overflow-checks=true",
    "-C", "codegen-units=1",
    "--emit=obj",
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_rustc_195() -> list[str]:
    rustup = shutil.which("rustup")
    if rustup:
        try:
            out = subprocess.check_output(
                [rustup, "which", "--toolchain", "1.95.0", "rustc"], text=True
            ).strip()
            if out and Path(out).is_file():
                return [out]
        except subprocess.CalledProcessError:
            pass
    rustc = shutil.which("rustc")
    if rustc:
        ver = subprocess.check_output([rustc, "--version"], text=True).strip()
        if "1.95.0" in ver:
            return [rustc]
    raise RuntimeError("rustc 1.95.0 toolchain not found")


def load_elf_text(path: Path) -> tuple[int, bytes, bytes]:
    raw = path.read_bytes()
    require(sha256_bytes(raw) == EXPECTED_NODE_SHA256, "Node #115 binary SHA-256 mismatch")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * 64) for i in range(e_shnum)]
    st_off, st_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = raw[st_off:st_off + st_sz]
    for sh in shdrs:
        nm = shstr[sh[0]:shstr.index(0, sh[0])].decode("utf-8", "replace")
        if nm == ".text":
            return sh[3], raw[sh[4]:sh[4] + sh[5]], raw
    raise RuntimeError(".text section not found in Node #115 binary")


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    _, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * 64) for i in range(e_shnum)]
    st_off, st_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = obj[st_off:st_off + st_sz]
    sec_names = [shstr[sh[0]:shstr.index(0, sh[0])].decode("utf-8", "replace") for sh in shdrs]

    sym_table: list[tuple[str, int]] = []
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            str_sh = shdrs[sh[6]]
            strtab = obj[str_sh[4]:str_sh[4] + str_sh[5]]
            for p in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, _info, _other, _shndx, _val, _sz = struct.unpack_from("<IBBHQQ", obj, p)
                nm = strtab[st_name:strtab.index(0, st_name)].decode("utf-8", "replace") if st_name else ""
                sym_table.append((nm, _shndx))
            break

    relocs_by_sec: dict[int, list[dict]] = {}
    for sh in shdrs:
        if sh[1] == 4:  # SHT_RELA
            tsec = sh[7]
            entries = []
            for p in range(sh[4], sh[4] + sh[5], sh[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = sym_table[r_sym][0] if r_sym < len(sym_table) else ""
                entries.append({
                    "offset": int(r_off),
                    "width": 4,
                    "type": int(r_type),
                    "addend": int(r_add),
                    "symbol": sym_name,
                })
            entries.sort(key=lambda e: e["offset"])
            relocs_by_sec[tsec] = entries

    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for i, (nm, sh) in enumerate(zip(sec_names, shdrs)):
        if nm.startswith(".text."):
            funcs[nm] = (obj[sh[4]:sh[4] + sh[5]], relocs_by_sec.get(i, []))
    return funcs


def compile_source(src_path: Path) -> bytes:
    src_text = src_path.read_text(encoding="utf-8")
    require("#![forbid(unsafe_code)]" in src_text, "Source must contain #![forbid(unsafe_code)]")
    rustc = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="abci_w11_") as td:
        out_o = Path(td) / "abci_w5.o"
        cmd = rustc + RUSTC_FLAGS + ["-o", str(out_o), str(src_path)]
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return out_o.read_bytes()


def run_rust_unit_tests(src_path: Path) -> None:
    rustc = find_rustc_195()
    with tempfile.TemporaryDirectory(prefix="abci_w11_test_") as td:
        test_bin = Path(td) / "abci_w11_tests"
        subprocess.run(
            rustc + ["--edition=2021", "--test", "-C", "opt-level=3", "-o", str(test_bin), str(src_path)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        res = subprocess.run([str(test_bin)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        require("test result: ok." in res.stdout, "Rust unit tests did not report ok")


def compare_body(compiled: bytes, target: bytes, relocs: list[dict]) -> tuple[int, int, list[int]]:
    require(len(compiled) == len(target), "Body length mismatch: %d vs %d" % (len(compiled), len(target)))
    masked: set[int] = set()
    for r in relocs:
        off = int(r["offset"])
        sz = int(r.get("width", 4))
        require(0 <= off and off + sz <= len(compiled), "Relocation out of bounds")
        for b in range(off, off + sz):
            masked.add(b)
    non_reloc_diffs = [i for i in range(len(compiled)) if compiled[i] != target[i] and i not in masked]
    raw_equal = sum(1 for i in range(len(compiled)) if compiled[i] == target[i])
    return raw_equal, len(masked), non_reloc_diffs


def build_artifacts() -> tuple[bytes, dict]:
    obj1 = compile_source(RUST_SRC)
    obj2 = compile_source(RUST_SRC)
    require(obj1 == obj2, "Double-build non-determinism detected in object file")

    funcs = parse_obj_functions(obj1)
    text_va, text_bytes, raw_elf = load_elf_text(NODE_BIN)
    tmeta = json.loads(TARGETS_PATH.read_text(encoding="utf-8"))
    targets = tmeta["targets"]

    sys.path.insert(0, str(REPO_ROOT / "tools"))
    import fde_extents
    _, fdes = fde_extents.eh_frame_records(raw_elf)
    fde_map = {r["start"]: r["end"] for r in fdes}

    shape_map: dict[str, tuple[int, int, str, list[dict], bytes]] = {}
    bodies_buf = bytearray()
    for t in targets:
        sym = t["symbol"]
        if sym in shape_map:
            continue
        needle = "%d%s" % (len(sym), sym)
        matches = [(nm, val) for nm, val in funcs.items() if needle in nm]
        require(len(matches) == 1, "Expected 1 compiled symbol for %s, got %d" % (sym, len(matches)))
        code, relocs = matches[0][1]
        off = len(bodies_buf)
        bodies_buf.extend(code)
        shape_map[sym] = (off, len(code), sha256_bytes(code), relocs, code)

    records = []
    total_bytes = 0
    total_raw_equal = 0
    total_relocs = 0
    total_reloc_bytes = 0

    for t in targets:
        va = int(t["start"])
        end = int(t["end"])
        sz = end - va
        require(fde_map.get(va) == end, "Exact FDE extent check failed at 0x%x" % va)
        tbody = text_bytes[va - text_va : end - text_va]
        t_sha = sha256_bytes(tbody)
        require(t_sha == t["target_body_sha256"], "Target digest mismatch at 0x%x" % va)

        off, c_sz, c_sha, relocs, code = shape_map[t["symbol"]]
        raw_eq, masked_b, diffs = compare_body(code, tbody, relocs)
        require(len(diffs) == 0, "Non-relocation diffs at 0x%x: %s" % (va, diffs[:16]))

        reloc_list = [
            {"offset": int(r["offset"]), "width": 4, "type": int(r["type"]), "addend": int(r["addend"])}
            for r in relocs
        ]
        records.append({
            "id": "node115-fp-i3923-abci-large-w11-%x" % va,
            "label": t["label"],
            "component": "abci",
            "target": "node115",
            "start": va,
            "end": end,
            "size": sz,
            "family": t["family"],
            "symbol": t["symbol"],
            "target_body_sha256": t_sha,
            "source_offset": off,
            "source_body_sha256": c_sha,
            "source": {
                "path": "research/work-items/RE-009-i3923-abci-large-structs-wave11/bodies.bin",
                "encoding": "binary",
                "offset": off,
                "length": c_sz,
                "body_sha256": c_sha,
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 -C overflow-checks=true clean-room rebuild (#![forbid(unsafe_code)], zero external deps)",
            "evidence": "research/work-items/RE-009-i3923-abci-large-structs-wave11/records.json",
            "relocations": reloc_list,
            "relocation_count": len(reloc_list),
            "masked_bytes": masked_b,
            "raw_equal_bytes": raw_eq,
            "non_reloc_diffs": 0,
            "relocation_qualified": True,
        })
        total_bytes += sz
        total_raw_equal += raw_eq
        total_relocs += len(reloc_list)
        total_reloc_bytes += masked_b

    summary = {
        "schema_version": 1,
        "work_item": "RE-009-i3923-abci-large-structs-wave11",
        "issue": "#3923",
        "component": "abci",
        "target": "node115",
        "target_binary_sha256": EXPECTED_NODE_SHA256,
        "compiler": "rustc 1.95.0",
        "rustc_flags": RUSTC_FLAGS,
        "forbid_unsafe_code": True,
        "double_build_deterministic": True,
        "unique_compiled_shapes": len(shape_map),
        "window_count": len(records),
        "total_bytes": total_bytes,
        "raw_equal_bytes": total_raw_equal,
        "raw_equal_pct": round(100.0 * total_raw_equal / total_bytes, 2),
        "total_relocations": total_relocs,
        "total_masked_bytes": total_reloc_bytes,
        "non_reloc_diffs": 0,
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": records,
    }
    return bytes(bodies_buf), summary


def check_manifest() -> None:
    lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    listed = {}
    for ln in lines:
        parts = ln.split(None, 1)
        require(len(parts) == 2, "Malformed MANIFEST.sha256 line: %s" % ln)
        digest, fname = parts[0], parts[1].strip()
        require(fname not in listed, "Duplicate MANIFEST.sha256 entry: %s" % fname)
        listed[fname] = digest
    packet_files = {
        p.relative_to(PACKET_DIR).as_posix()
        for p in PACKET_DIR.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    require(set(listed) == packet_files,
            "MANIFEST.sha256 file set mismatch: listed %s, packet %s" % (sorted(listed), sorted(packet_files)))
    for fname, digest in listed.items():
        p = PACKET_DIR / fname
        require(p.is_file(), "Manifest entry missing: %s" % fname)
        actual = sha256_bytes(p.read_bytes())
        require(actual == digest, "Manifest SHA-256 mismatch for %s" % fname)


def run_negative_controls(bodies: bytes, summary: dict, text_va: int, text_bytes: bytes) -> dict[str, bool]:
    rec0 = summary["records"][0]
    src = rec0["source"]
    code = bodies[src["offset"] : src["offset"] + src["length"]]
    va, end = int(rec0["start"]), int(rec0["end"])
    tgt = text_bytes[va - text_va : end - text_va]
    rels = rec0["relocations"]
    masked = {b for r in rels for b in range(r["offset"], r["offset"] + int(r.get("width", 4)))}

    results: dict[str, bool] = {}

    # NC1: 1-bit flip in first non-relocation byte
    flip_idx = next(i for i in range(len(code)) if i not in masked)
    mut = bytearray(code)
    mut[flip_idx] ^= 0x01
    _, _, diffs = compare_body(bytes(mut), tgt, rels)
    require(len(diffs) == 1, "NC1 failed to detect 1-bit flip")
    results["nc1_body_1bit_flip"] = True

    # NC2: shift first relocation offset by +1
    rels_shift = [dict(r) for r in rels]
    rels_shift[0]["offset"] += 1
    _, _, diffs = compare_body(code, tgt, rels_shift)
    require(len(diffs) > 0, "NC2 failed to detect +1 relocation shift")
    results["nc2_reloc_shift_plus1"] = True

    # NC3: drop one relocation mask entry
    rels_drop = rels[1:]
    _, _, diffs = compare_body(code, tgt, rels_drop)
    require(len(diffs) > 0, "NC3 failed to detect dropped relocation")
    results["nc3_reloc_drop"] = True

    # NC4: truncate 1 byte
    nc4_ok = False
    try:
        compare_body(code[:-1], tgt, rels)
    except RuntimeError:
        nc4_ok = True
    require(nc4_ok, "NC4 failed to detect size truncation")
    results["nc4_size_truncation"] = True

    # NC5: shifted target VA (+4)
    wrong_tgt = text_bytes[va + 4 - text_va : end + 4 - text_va]
    _, _, diffs = compare_body(code, wrong_tgt, rels)
    require(len(diffs) > 0, "NC5 failed to detect shifted target VA")
    results["nc5_wrong_target_va"] = True

    # NC6: missing #![forbid(unsafe_code)] gate
    nc6_ok = False
    with tempfile.TemporaryDirectory(prefix="abci_w11_nc6_") as td:
        bad_rs = Path(td) / "bad.rs"
        bad_rs.write_text("pub fn f() -> u64 { 0 }\n", encoding="utf-8")
        try:
            compile_source(bad_rs)
        except RuntimeError:
            nc6_ok = True
    require(nc6_ok, "NC6 failed to reject source missing forbid(unsafe_code)")
    results["nc6_forbid_unsafe_gate"] = True

    return results


def verify_stored(rebuild: bool = False) -> dict:
    check_manifest()
    bodies = BODIES_PATH.read_bytes()
    summary = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    require(sha256_bytes(bodies) == summary["bodies_sha256"], "bodies.bin SHA-256 mismatch")

    text_va, text_bytes, _ = load_elf_text(NODE_BIN)
    tot_b = 0
    tot_raw = 0
    tot_rel = 0
    for rec in summary["records"]:
        va, end = int(rec["start"]), int(rec["end"])
        tbody = text_bytes[va - text_va : end - text_va]
        require(sha256_bytes(tbody) == rec["target_body_sha256"], "Target digest mismatch at 0x%x" % va)
        src = rec["source"]
        code = bodies[src["offset"] : src["offset"] + src["length"]]
        require(sha256_bytes(code) == src["body_sha256"], "Source digest mismatch at 0x%x" % va)
        raw_eq, masked_b, diffs = compare_body(code, tbody, rec["relocations"])
        require(len(diffs) == 0, "Non-reloc diffs at 0x%x" % va)
        require(raw_eq == rec["raw_equal_bytes"], "raw_equal_bytes mismatch at 0x%x" % va)
        require(masked_b == rec["masked_bytes"], "masked_bytes mismatch at 0x%x" % va)
        tot_b += end - va
        tot_raw += raw_eq
        tot_rel += len(rec["relocations"])

    require(tot_b == summary["total_bytes"], "total_bytes mismatch")
    require(tot_raw == summary["raw_equal_bytes"], "raw_equal_bytes total mismatch")
    require(tot_rel == summary["total_relocations"], "total_relocations total mismatch")

    nc = run_negative_controls(bodies, summary, text_va, text_bytes)
    rebuilt = False
    if rebuild:
        run_rust_unit_tests(RUST_SRC)
        new_bodies, new_summary = build_artifacts()
        require(new_bodies == bodies, "Rebuilt bodies.bin differs from stored bodies.bin")
        require(new_summary == summary, "Rebuilt records.json differs from stored records.json")
        rebuilt = True

    return {
        "window_count": len(summary["records"]),
        "total_bytes": tot_b,
        "raw_equal_bytes": tot_raw,
        "total_relocations": tot_rel,
        "rebuild_verified": rebuilt,
        "negative_controls": nc,
    }


def write_manifest() -> None:
    files = [
        "README.md",
        "bodies.bin",
        "large_structs_wave11.rs",
        "records.json",
        "targets.json",
        "verify.py",
    ]
    lines = ["%s  %s" % (sha256_bytes((PACKET_DIR / f).read_bytes()), f) for f in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    if args.generate:
        run_rust_unit_tests(RUST_SRC)
        bodies, summary = build_artifacts()
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        print(
            "GENERATED %d windows, %d B (%d B = %.2f%% raw-equal), %d relocs, %d shapes"
            % (
                summary["window_count"],
                summary["total_bytes"],
                summary["raw_equal_bytes"],
                summary["raw_equal_pct"],
                summary["total_relocations"],
                summary["unique_compiled_shapes"],
            )
        )
        return 0

    if args.verify:
        res = verify_stored(rebuild=args.rebuild)
        print(
            "PASS: %d windows, %d B (%d B raw-equal), %d relocs, rebuild=%s, negative_controls=%d/6"
            % (
                res["window_count"],
                res["total_bytes"],
                res["raw_equal_bytes"],
                res["total_relocations"],
                res["rebuild_verified"],
                len(res["negative_controls"]),
            )
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
