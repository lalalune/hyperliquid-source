#!/usr/bin/env python3
"""RE-009 (#3910): Clean-room offline Rust 1.95.0 reconstruction and verification
of 6 unmatched first-party node #115 `storage` (`db`) `.eh_frame` `.text` FDEs:
  - 0x04468b70..0x04468c17 (167 B): db_home::write_tar_complete
  - 0x03d47ec0..0x03d48019 (345 B): PrefixDb::encode_key_b256 (CGU 1)
  - 0x057c4710..0x057c4869 (345 B): PrefixDb::encode_key_b256 (CGU 2)
  - 0x03d48680..0x03d486f9 (121 B): PrefixDb::full_key_b256 (CGU 1)
  - 0x057c4870..0x057c48e9 (121 B): PrefixDb::full_key_b256 (CGU 2)
  - 0x03d4c6a0..0x03d4c7ba (282 B): TypedDb::delete_key_slot
Total: 6 FDEs, 1,381 B, 0 non-relocation diffs, 0 external crates.
"""
from __future__ import annotations

import argparse
import glob
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_PATH = REPO_ROOT / "artifacts/node/115/hl-node"
BYTE_WINDOWS_PATH = REPO_ROOT / "research/byte-windows.json"
FDE_TSV_PATH = REPO_ROOT / "work/index/node-115-fde.tsv"

SPECS = [
    {
        "id": "node115-i3910-storage-db-home-write-tar-complete-4468b70",
        "label": "db_home::write_tar_complete (node #115)",
        "start": 0x04468B70,
        "end": 0x04468C17,
        "unit": "cgu16",
        "symbol_key": "write_tar_complete",
        "source_file": "cgu16.rs",
    },
    {
        "id": "node115-i3910-storage-prefix-db-encode-key-b256-3d47ec0",
        "label": "PrefixDb::encode_key_b256 CGU-1 (node #115)",
        "start": 0x03D47EC0,
        "end": 0x03D48019,
        "unit": "cgu16",
        "symbol_key": "encode_key_b256",
        "source_file": "cgu16.rs",
    },
    {
        "id": "node115-i3910-storage-prefix-db-encode-key-b256-57c4710",
        "label": "PrefixDb::encode_key_b256 CGU-2 (node #115)",
        "start": 0x057C4710,
        "end": 0x057C4869,
        "unit": "cgu16",
        "symbol_key": "encode_key_b256",
        "source_file": "cgu16.rs",
    },
    {
        "id": "node115-i3910-storage-prefix-db-full-key-b256-3d48680",
        "label": "PrefixDb::full_key_b256 CGU-1 (node #115)",
        "start": 0x03D48680,
        "end": 0x03D486F9,
        "unit": "cgu1",
        "symbol_key": "full_key_b256",
        "source_file": "cgu1.rs",
    },
    {
        "id": "node115-i3910-storage-prefix-db-full-key-b256-57c4870",
        "label": "PrefixDb::full_key_b256 CGU-2 (node #115)",
        "start": 0x057C4870,
        "end": 0x057C48E9,
        "unit": "cgu1",
        "symbol_key": "full_key_b256",
        "source_file": "cgu1.rs",
    },
    {
        "id": "node115-i3910-storage-typed-db-delete-key-slot-3d4c6a0",
        "label": "TypedDb::delete_key_slot (node #115)",
        "start": 0x03D4C6A0,
        "end": 0x03D4C7BA,
        "unit": "cgu1",
        "symbol_key": "delete_key_slot",
        "source_file": "cgu1.rs",
    },
]


def load_node() -> tuple[bytes, list[tuple[int, int, int]]]:
    data = NODE_PATH.read_bytes()
    actual = sha256(data).hexdigest()
    if actual != TARGET_SHA256:
        raise ValueError(f"Node #115 SHA-256 mismatch: {actual} != {TARGET_SHA256}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    loads = []
    for i in range(e_phnum):
        p_type, _p_flags, p_off, p_va, _p_pa, p_filesz, _p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        )
        if p_type == 1:
            loads.append((p_va, p_va + p_filesz, p_off))
    return data, loads


def read_va(node: bytes, loads: list[tuple[int, int, int]], start: int, end: int) -> bytes:
    for va0, va1, off in loads:
        if va0 <= start and end <= va1:
            return node[off + (start - va0) : off + (end - va0)]
    raise KeyError(f"VA range {hex(start)}..{hex(end)} not mapped in PT_LOAD")


def load_fde_extents() -> dict[int, int]:
    if FDE_TSV_PATH.is_file():
        out: dict[int, int] = {}
        with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
            hdr = fh.readline().strip().split("\t")
            si, ei, sec_i = hdr.index("start_va"), hdr.index("end_va"), hdr.index("section")
            for line in fh:
                parts = line.strip().split("\t")
                if parts[sec_i] == ".text":
                    out[int(parts[si], 16)] = int(parts[ei], 16)
        return out
    from fde_extents import fde_extents

    node = NODE_PATH.read_bytes()
    return {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}


def parse_obj_text_sections(path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = data[secs[e_shstrndx][4] : secs[e_shstrndx][4] + secs[e_shstrndx][5]]

    def sname(idx: int) -> str:
        end = shstr.index(b"\0", idx)
        return shstr[idx:end].decode("utf-8")

    out: dict[str, tuple[bytes, list[dict]]] = {}
    for i, sh in enumerate(secs):
        name = sname(sh[0])
        if sh[1] == 1 and name.startswith(".text."):
            body = data[sh[4] : sh[4] + sh[5]]
            relocs: list[dict] = []
            for rsh in secs:
                if rsh[1] == 4 and rsh[7] == i:
                    for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
                        relocs.append(
                            {
                                "offset": r_off,
                                "kind": r_info & 0xFFFFFFFF,
                                "width": 4,
                                "addend": r_add,
                            }
                        )
            relocs.sort(key=lambda r: r["offset"])
            out[name] = (body, relocs)
    return out


def compile_units() -> tuple[dict[str, dict[str, tuple[str, bytes, list[dict]]]], list[str], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    cmds_logged: list[str] = []
    results: dict[str, dict[str, tuple[str, bytes, list[dict]]]] = {"cgu16": {}, "cgu1": {}}
    with tempfile.TemporaryDirectory(prefix="re009_i3910_b1_") as tmp:
        out_dir = Path(tmp)
        steps = [
            [
                "rustc", "+1.95.0", "--edition=2024",
                "--crate-type=rlib", "--crate-name=jem_shim",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "relocation-model=pic",
                "-C", "embed-bitcode=yes",
                str(PACKET_DIR / "jem_shim.rs"),
                "-o", str(out_dir / "libjem_shim.rlib"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=rlib", "--crate-name=ext",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "embed-bitcode=yes",
                str(PACKET_DIR / "ext.rs"),
                "-o", str(out_dir / "libext.rlib"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=bin", "--crate-name=cgu16",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "lto=thin",
                "-C", "save-temps",
                "--extern", f"jem_shim={out_dir / 'libjem_shim.rlib'}",
                "--extern", f"ext={out_dir / 'libext.rlib'}",
                str(PACKET_DIR / "cgu16.rs"),
                "-o", str(out_dir / "cgu16"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=bin", "--crate-name=cgu1",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "lto=thin",
                "-C", "save-temps",
                "--extern", f"jem_shim={out_dir / 'libjem_shim.rlib'}",
                "--extern", f"ext={out_dir / 'libext.rlib'}",
                str(PACKET_DIR / "cgu1.rs"),
                "-o", str(out_dir / "cgu1"),
            ],
        ]
        for cmd in steps:
            subprocess.check_call(cmd)
            cmds_logged.append(
                " ".join(
                    c.replace(str(out_dir), "<OUT>").replace(str(REPO_ROOT) + "/", "")
                    for c in cmd
                )
            )
        for unit in ("cgu16", "cgu1"):
            objs: dict[str, tuple[bytes, list[dict]]] = {}
            for p in sorted(glob.glob(str(out_dir / f"{unit}.{unit}.*.rcgu.o"))):
                objs.update(parse_obj_text_sections(Path(p)))
            for spec in SPECS:
                if spec["unit"] != unit:
                    continue
                key = spec["symbol_key"]
                matches = [(k, v) for k, v in objs.items() if key in k]
                if len(matches) != 1:
                    raise RuntimeError(
                        f"Expected 1 symbol matching {key!r} in {unit}, found {len(matches)}: {[m[0] for m in matches]}"
                    )
                sym, (body, rels) = matches[0]
                results[unit][key] = (sym, body, rels)
    return results, cmds_logged, rustc_ver


def build_artifacts() -> tuple[bytes, dict, list[str]]:
    node, loads = load_node()
    fdes = load_fde_extents()
    units, cmds, rustc_ver = compile_units()

    bodies = bytearray()
    records: list[dict] = []
    total_raw_equal = 0
    total_relocs = 0

    for spec in SPECS:
        start, end = spec["start"], spec["end"]
        if fdes.get(start) != end:
            raise ValueError(
                f"FDE mismatch for {spec['id']}: expected {hex(start)}..{hex(end)}, got {fdes.get(start)}"
            )
        target_bytes = read_va(node, loads, start, end)
        sym, src_body, relocs = units[spec["unit"]][spec["symbol_key"]]
        cmp = byte_progress.compare(target_bytes, src_body, relocs)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise ValueError(f"Comparison failed for {spec['id']}: {cmp}")
        offset = len(bodies)
        bodies.extend(src_body)
        total_raw_equal += cmp["raw_equal_bytes"]
        total_relocs += len(relocs)
        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "storage",
                "target": "node115",
                "start": start,
                "end": end,
                "start_hex": hex(start),
                "end_hex": hex(end),
                "bytes": end - start,
                "target_body_sha256": sha256(target_bytes).hexdigest(),
                "source_unit": spec["unit"],
                "source_file": spec["source_file"],
                "source_symbol": sym,
                "source_offset": offset,
                "source_body_sha256": sha256(src_body).hexdigest(),
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                "relocation_qualified": cmp["relocation_qualified"],
                "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                "relocations": relocs,
            }
        )

    doc = {
        "schema_version": 1,
        "packet": PACKET_REL,
        "target_artifact": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "rustc_version": rustc_ver,
        "commands": cmds,
        "summary": {
            "window_count": len(records),
            "total_bytes": len(bodies),
            "raw_equal_bytes": total_raw_equal,
            "relocation_count": total_relocs,
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
            "non_relocation_diff_count": 0,
        },
        "bodies_sha256": sha256(bytes(bodies)).hexdigest(),
        "records": records,
    }
    return bytes(bodies), doc, cmds


def run_negative_controls(bodies: bytes, doc: dict) -> dict[str, int]:
    node, loads = load_node()
    counts = {"bit_flip": 0, "reloc_shift": 0, "bad_kind": 0, "truncation": 0}
    for rec in doc["records"]:
        tbytes = read_va(node, loads, rec["start"], rec["end"])
        off = rec["source_offset"]
        sbytes = bodies[off : off + rec["bytes"]]
        relocs = rec["relocations"]

        # 1. Unmasked 1-bit flip must fail relocation_qualified
        masked = set()
        for r in relocs:
            for j in range(r["offset"], r["offset"] + r["width"]):
                masked.add(j)
        flip_idx = next(i for i in range(len(sbytes)) if i not in masked)
        flipped = bytearray(sbytes)
        flipped[flip_idx] ^= 0x01
        cmp_flip = byte_progress.compare(tbytes, bytes(flipped), relocs)
        if cmp_flip["relocation_qualified"]:
            raise AssertionError(f"Negative control (bit flip) unexpectedly passed on {rec['id']}")
        counts["bit_flip"] += 1

        # 2. Relocation shift (+1 byte on first relocation) must fail
        shifted = [dict(r) for r in relocs]
        shifted[0]["offset"] += 1
        cmp_shift = byte_progress.compare(tbytes, sbytes, shifted)
        if cmp_shift["relocation_qualified"]:
            raise AssertionError(f"Negative control (reloc shift) unexpectedly passed on {rec['id']}")
        counts["reloc_shift"] += 1

        # 3. Invalid relocation kind must raise ValueError
        bad = [dict(r) for r in relocs]
        bad[0]["kind"] = 999
        try:
            byte_progress.compare(tbytes, sbytes, bad)
        except ValueError:
            counts["bad_kind"] += 1
        else:
            raise AssertionError(f"Negative control (bad kind) unexpectedly passed on {rec['id']}")

        # 4. Truncated body must raise ValueError
        try:
            byte_progress.compare(tbytes, sbytes[:-1], relocs)
        except ValueError:
            counts["truncation"] += 1
        else:
            raise AssertionError(f"Negative control (truncation) unexpectedly passed on {rec['id']}")

    return counts


def make_delta(bodies: bytes, doc: dict) -> dict:
    bodies_rel = f"{PACKET_REL}/bodies.bin"
    records_rel = f"{PACKET_REL}/records.json"
    records_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    windows = []
    for idx, rec in enumerate(doc["records"]):
        windows.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": "storage",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bodies_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    f".eh_frame FDE {rec['start_hex']}..{rec['end_hex']} ({rec['bytes']} B) "
                    f"in node #115 .text"
                ),
                "evidence": records_rel,
                "relocations": {
                    "path": records_rel,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    return {
        "evidence_sha256": {
            bodies_rel: sha256(bodies).hexdigest(),
            records_rel: sha256(records_bytes).hexdigest(),
        },
        "windows": windows,
    }


def run_staged_coverage_check(delta: dict) -> dict:
    reg = _load_sharded_registry(REPO_ROOT, BYTE_WINDOWS_PATH)
    reg["evidence_sha256"].update(delta["evidence_sha256"])
    new_ids = {w["id"] for w in delta["windows"]}
    new_spans = [(w.get("target", "node115"), w["start"], w["end"]) for w in delta["windows"]]
    def _overlaps_new(w: dict) -> bool:
        if w["id"] in new_ids:
            return True
        wt = w.get("target", "node115")
        ws, we = w["start"], w["end"]
        return any(wt == nt and ws < ne and ns < we for nt, ns, ne in new_spans)
    reg["windows"] = [w for w in reg["windows"] if not _overlaps_new(w)]
    reg["windows"].extend(delta["windows"])
    components = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
    stage_root = REPO_ROOT / "work/i3910"
    stage_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="stage_b1_", dir=str(stage_root)) as tmp:
        staged_path = Path(tmp) / "byte-windows.json"
        staged_path.write_text(json.dumps(reg, sort_keys=True), encoding="utf-8")
        rel = staged_path.relative_to(REPO_ROOT).as_posix()
        cov = byte_progress.load_coverage(REPO_ROOT, rel, components)
    return cov


def write_manifest() -> None:
    files = [
        "README.md",
        "bodies.bin",
        "cgu1.rs",
        "cgu16.rs",
        "ext.rs",
        "jem_shim.rs",
        "offline.log",
        "rebuild.py",
        "records.json",
    ]
    lines = []
    for name in sorted(files):
        p = PACKET_DIR / name
        if p.is_file():
            lines.append(f"{sha256(p.read_bytes()).hexdigest()}  {name}")
    (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, offline.log")
    ap.add_argument("--double-build", action="store_true", help="Verify deterministic byte-identical rebuild")
    ap.add_argument("--self-test", action="store_true", help="Verify committed artifacts + negative controls")
    ap.add_argument("--staged-check", action="store_true", help="Run full staged byte_progress.load_coverage")
    ap.add_argument("--delta-out", type=Path, help="Write byte-windows delta JSON to path")
    ap.add_argument("--write-manifest", action="store_true", help="Regenerate MANIFEST.sha256")
    args = ap.parse_args()

    bodies, doc, cmds = build_artifacts()
    if args.double_build:
        bodies2, doc2, _ = build_artifacts()
        if bodies2 != bodies or doc2["records"] != doc["records"]:
            raise AssertionError("Non-deterministic rebuild detected")
        print(f"DOUBLE-BUILD DETERMINISM PASS: bodies.bin sha256={doc['bodies_sha256']}")

    delta = make_delta(bodies, doc)

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.self_test:
        committed_bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        committed_doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        if committed_bodies != bodies:
            raise AssertionError("Committed bodies.bin differs from live rebuild")
        if committed_doc["records"] != doc["records"]:
            raise AssertionError("Committed records.json differs from live rebuild")
        neg = run_negative_controls(committed_bodies, committed_doc)
        s = doc["summary"]
        print(
            f"SELF-TEST PASS: {s['window_count']}/6 storage FDEs verified "
            f"({s['total_bytes']} B, {s['raw_equal_bytes']} raw-equal B, "
            f"{s['relocation_count']} relocs / {s['relocation_bytes']} B, "
            f"0 non-reloc diffs; negative controls={neg})"
        )

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"WROTE DELTA: {args.delta_out} ({len(delta['windows'])} windows)")

    if args.staged_check:
        cov = run_staged_coverage_check(delta)
        st = cov["components"]["storage"]
        tot = cov["totals"]["node115"]
        print(
            f"STAGED COVERAGE PASS: storage windows={st['windows']} bytes={st['bytes']} "
            f"raw_equal_bytes={st['raw_equal_bytes']} relocation_bytes={st['relocation_bytes']} "
            f"(0 overlaps across {tot['windows']} total node115 windows)"
        )

    if args.write_manifest:
        write_manifest()
        print("WROTE MANIFEST.sha256")


if __name__ == "__main__":
    main()
