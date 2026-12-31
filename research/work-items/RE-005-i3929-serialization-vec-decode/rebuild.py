#!/usr/bin/env python3
"""Offline verifier and deterministic builder for 13 new node #115 serialization Vec<T> Decode FDEs (+8,214 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
REL_BODIES = "research/work-items/RE-005-i3929-serialization-vec-decode/bodies.bin"
REL_RECORDS = "research/work-items/RE-005-i3929-serialization-vec-decode/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

# Template key -> expected compiled body size and expected relocation count.
TEMPLATE_SPECS = {
    "decode_vec_with_24a8": (578, 9),
    "decode_vec_with_32a1": (555, 9),
    "decode_vec_with_32a8": (547, 9),
    "decode_vec_with_72a8": (642, 9),
    "decode_vec_with_96a8": (687, 9),
    "decode_vec_with_104a8": (693, 9),
    "vec_decode_72a8_direct": (639, 10),
}

TARGETS = [
    (
        0x232BE90,
        0x232C13F,
        "node115-fp-i3929-serialization-vec-dec-96a8-232be90",
        "decode_vec_with_96a8",
        "serialization bincode_fork Vec<T> decode helper (size=96, align=8, !Drop, CGU 1 #1, 0x232be90)",
    ),
    (
        0x232C3C0,
        0x232C5EB,
        "node115-fp-i3929-serialization-vec-dec-32a1-232c3c0",
        "decode_vec_with_32a1",
        "serialization bincode_fork Vec<T> decode helper (size=32, align=1, !Drop, CGU 1, 0x232c3c0)",
    ),
    (
        0x232C5F0,
        0x232C89F,
        "node115-fp-i3929-serialization-vec-dec-96a8-232c5f0",
        "decode_vec_with_96a8",
        "serialization bincode_fork Vec<T> decode helper (size=96, align=8, !Drop, CGU 1 #2, 0x232c5f0)",
    ),
    (
        0x232C8A0,
        0x232CB55,
        "node115-fp-i3929-serialization-vec-dec-104a8-232c8a0",
        "decode_vec_with_104a8",
        "serialization bincode_fork Vec<T> decode helper (size=104, align=8, !Drop, CGU 1, 0x232c8a0)",
    ),
    (
        0x232CB60,
        0x232CD83,
        "node115-fp-i3929-serialization-vec-dec-32a8-232cb60",
        "decode_vec_with_32a8",
        "serialization bincode_fork Vec<T> decode helper (size=32, align=8, !Drop, CGU 1 #1, 0x232cb60)",
    ),
    (
        0x232CD90,
        0x232CFD2,
        "node115-fp-i3929-serialization-vec-dec-24a8-232cd90",
        "decode_vec_with_24a8",
        "serialization bincode_fork Vec<T> decode helper (size=24, align=8, !Drop, CGU 1, 0x232cd90)",
    ),
    (
        0x232CFE0,
        0x232D262,
        "node115-fp-i3929-serialization-vec-dec-72a8-232cfe0",
        "decode_vec_with_72a8",
        "serialization bincode_fork Vec<T> decode helper (size=72, align=8, !Drop, CGU 1, 0x232cfe0)",
    ),
    (
        0x232D270,
        0x232D51F,
        "node115-fp-i3929-serialization-vec-dec-96a8-232d270",
        "decode_vec_with_96a8",
        "serialization bincode_fork Vec<T> decode helper (size=96, align=8, !Drop, CGU 1 #3, 0x232d270)",
    ),
    (
        0x232D520,
        0x232D743,
        "node115-fp-i3929-serialization-vec-dec-32a8-232d520",
        "decode_vec_with_32a8",
        "serialization bincode_fork Vec<T> decode helper (size=32, align=8, !Drop, CGU 1 #2, 0x232d520)",
    ),
    (
        0x58251A0,
        0x58253E2,
        "node115-fp-i3929-serialization-vec-dec-24a8-58251a0",
        "decode_vec_with_24a8",
        "serialization bincode_fork Vec<T> decode helper (size=24, align=8, !Drop, CGU 2, 0x58251a0)",
    ),
    (
        0x58253F0,
        0x582566F,
        "node115-fp-i3929-serialization-vec-dec-72a8-dir-58253f0",
        "vec_decode_72a8_direct",
        "serialization bincode_fork <Vec<T> as Decode>::decode (size=72, align=8, !Drop, CGU 2 direct, 0x58253f0)",
    ),
    (
        0x5825BB0,
        0x5825E5F,
        "node115-fp-i3929-serialization-vec-dec-96a8-5825bb0",
        "decode_vec_with_96a8",
        "serialization bincode_fork Vec<T> decode helper (size=96, align=8, !Drop, CGU 2 #1, 0x5825bb0)",
    ),
    (
        0x5826110,
        0x58263BF,
        "node115-fp-i3929-serialization-vec-dec-96a8-5826110",
        "decode_vec_with_96a8",
        "serialization bincode_fork Vec<T> decode helper (size=96, align=8, !Drop, CGU 2 #3, 0x5826110)",
    ),
]


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise AssertionError(f"VA {hex(va)} not mapped")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.is_file():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_templates(jemalloc_deps: Path | None = None, target_dir: Path | None = None) -> tuple[dict, str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="hl-ser-vecdec-") as tmp:
        root = Path(tmp)
        rlib_bf = root / "libbincode_fork.rlib"
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name=bincode_fork", "--crate-type=rlib",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "-o", str(rlib_bf), str(PACKET_DIR / "bincode_fork.rs"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        rlib_ty = root / "libtypes_crate.rlib"
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name=types_crate", "--crate-type=rlib",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "--extern", f"bincode_fork={rlib_bf}",
                "-o", str(rlib_ty), str(PACKET_DIR / "types_crate.rs"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        app_objs: list[Path] = []
        if jemalloc_deps is not None:
            jems = sorted(jemalloc_deps.glob("libtikv_jemallocator-*.rlib"))
            if not jems:
                raise AssertionError(f"no libtikv_jemallocator-*.rlib in {jemalloc_deps}")
            app_out = root / "app_out"
            app_out.mkdir()
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--edition=2021", "--crate-name=app", "--crate-type=bin",
                    "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
                    "-L", f"dependency={jemalloc_deps}", "-L", f"dependency={root}",
                    "--extern", f"bincode_fork={rlib_bf}",
                    "--extern", f"types_crate={rlib_ty}",
                    "--extern", f"tikv_jemallocator={jems[0]}",
                    str(PACKET_DIR / "app.rs"), "--out-dir", str(app_out),
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            app_objs = sorted(app_out.glob("app.app.*.o"))
        else:
            ws = root / "ws"
            (ws / "bincode_fork/src").mkdir(parents=True)
            (ws / "types_crate/src").mkdir(parents=True)
            (ws / "app/src").mkdir(parents=True)
            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["bincode_fork", "types_crate", "app"]\nresolver = "2"\n\n'
                '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n',
                encoding="utf-8",
            )
            (ws / "bincode_fork/Cargo.toml").write_text(
                '[package]\nname = "bincode_fork"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (ws / "bincode_fork/src/lib.rs").write_text(
                (PACKET_DIR / "bincode_fork.rs").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (ws / "types_crate/Cargo.toml").write_text(
                '[package]\nname = "types_crate"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nbincode_fork = { path = "../bincode_fork" }\n',
                encoding="utf-8",
            )
            (ws / "types_crate/src/lib.rs").write_text(
                (PACKET_DIR / "types_crate.rs").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (ws / "app/Cargo.toml").write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\n'
                'bincode_fork = { path = "../bincode_fork" }\n'
                'types_crate = { path = "../types_crate" }\n'
                'tikv-jemallocator = "=0.6.0"\n',
                encoding="utf-8",
            )
            (ws / "app/src/main.rs").write_text(
                (PACKET_DIR / "app.rs").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            td = target_dir if target_dir is not None else (ws / "target")
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = str(td)
            env["RUSTFLAGS"] = "-C save-temps"
            subprocess.run(
                ["cargo", "+1.95.0", "build", "--offline", "--release", "--manifest-path", str(ws / "Cargo.toml")],
                check=True,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            app_objs = sorted((td / "release/deps").glob("app-*.rcgu.o"))

        # Identify each template uniquely by (symbol_family, exact_body_len, reloc_count).
        by_spec: dict[tuple[str, int, int], tuple[str, bytes, list]] = {}
        for obj in app_objs:
            for syms, body, relocs in object_functions(obj.read_bytes()):
                sym = syms[0] if syms else ""
                if "decode_vec_with" in sym:
                    fam = "indirect"
                elif "Vec" in sym and "Decode" in sym and "bincode_fork" in sym:
                    fam = "direct"
                else:
                    continue
                key = (fam, len(body), len(relocs))
                if key in by_spec:
                    raise AssertionError(f"duplicate template match for {key}: {by_spec[key][0]} vs {sym}")
                by_spec[key] = (sym, body, relocs)

        found: dict[str, tuple[str, bytes, list]] = {}
        for tkey, (expected_len, expected_relocs) in TEMPLATE_SPECS.items():
            fam = "direct" if tkey.endswith("_direct") else "indirect"
            spec = (fam, expected_len, expected_relocs)
            if spec not in by_spec:
                raise AssertionError(f"missing compiled template {tkey} {spec}; got {sorted(by_spec.keys())}")
            found[tkey] = by_spec[spec]
        return found, rustc_ver


def build_packet(
    jemalloc_deps: Path | None = None,
    target_dir: Path | None = None,
    write_outputs: bool = False,
    delta_out: Path | None = None,
) -> tuple[dict, bytes, dict]:
    binary, secs = load_binary()
    fdes = load_fde_map()
    templates, rustc_ver = compile_templates(jemalloc_deps=jemalloc_deps, target_dir=target_dir)

    bodies = bytearray()
    records = []
    windows = []
    total_bytes = total_raw = total_relocs = 0

    for idx, (start, end, wid, tkey, label) in enumerate(TARGETS):
        if fdes and fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {hex(start)}: expected {hex(end)}, got {hex(fdes.get(start, 0))}")
        tb = binary[va_to_off(secs, start) : va_to_off(secs, end)]
        sym, cb, raw_rels = templates[tkey]
        rels = [{"offset": r[0], "type": r[1], "addend": r[2], "width": 4} for r in raw_rels]
        if len(cb) != len(tb):
            raise AssertionError(f"{wid}: compiled len {len(cb)} != target len {len(tb)}")
        cmp_res = compare(cb, tb, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"{wid}: non-relocation diffs {cmp_res['non_relocation_difference_offsets']}")
        offset = len(bodies)
        bodies.extend(cb)
        total_bytes += len(tb)
        total_raw += cmp_res["raw_equal_bytes"]
        total_relocs += len(rels)
        records.append({
            "id": wid, "label": label, "template": tkey, "symbol": sym,
            "start": start, "end": end, "start_hex": hex(start), "end_hex": hex(end),
            "length": len(tb), "source_offset": offset,
            "target_body_sha256": sha256_bytes(tb), "source_body_sha256": sha256_bytes(cb),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"], "relocation_count": len(rels),
            "relocation_qualified": True, "non_relocation_diffs": 0, "relocations": rels,
        })
        windows.append({
            "id": wid, "label": label, "component": "serialization", "target": "node115",
            "start": start, "end": end, "target_body_sha256": sha256_bytes(tb),
            "source": {"path": REL_BODIES, "encoding": "binary", "offset": offset,
                       "length": len(cb), "body_sha256": sha256_bytes(cb)},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": ("Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                               "-C opt-level=3 -C overflow-checks=yes -C lto=thin clean-room bincode_fork rebuild"),
            "evidence": REL_RECORDS,
            "relocations": {"path": REL_RECORDS, "pointer": ["records", idx, "relocations"]},
        })

    bodies_bytes = bytes(bodies)
    doc = {
        "schema_version": 1,
        "work_item": "RE-005-i3929-serialization-vec-decode",
        "component": "serialization",
        "target": {"release": "115", "path": "artifacts/node/115/hl-node",
                   "sha256": EXPECTED_BINARY_SHA256, "size": EXPECTED_BINARY_SIZE},
        "toolchain": {"rustc": rustc_ver,
                      "flags": "edition=2021 opt-level=3 overflow-checks=yes lto=thin tikv-jemallocator=0.6.0"},
        "bodies_file": "bodies.bin",
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "summary": {"matched_fdes": len(records), "matched_bytes": total_bytes,
                    "raw_equal_bytes": total_raw, "relocation_count": total_relocs,
                    "non_relocation_diffs": 0},
        "records": records,
    }
    rec_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    delta = {
        "evidence_sha256": {REL_BODIES: sha256_bytes(bodies_bytes),
                            REL_RECORDS: sha256_bytes(rec_text.encode("utf-8"))},
        "windows": windows,
    }
    if write_outputs:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(rec_text, encoding="utf-8")
    if delta_out is not None:
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc, bodies_bytes, delta


def verify_saved(self_test: bool = False) -> dict:
    binary, secs = load_binary()
    fdes = load_fde_map()
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if doc["target"]["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("records.json target sha256 mismatch")
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")
    records = doc["records"]
    if [r["id"] for r in records] != [t[2] for t in TARGETS]:
        raise AssertionError("records do not match TARGETS")

    intervals = []
    tot_b = tot_raw = tot_rels = 0
    flips = shifts = truncs = 0
    for rec in records:
        start, end = int(rec["start"]), int(rec["end"])
        length = end - start
        if fdes and fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch at {hex(start)}")
        intervals.append((start, end, rec["id"]))
        tb = binary[va_to_off(secs, start) : va_to_off(secs, end)]
        if sha256_bytes(tb) != rec["target_body_sha256"]:
            raise AssertionError(f"{rec['id']}: target_body_sha256 mismatch")
        cb = bodies[rec["source_offset"] : rec["source_offset"] + length]
        if sha256_bytes(cb) != rec["source_body_sha256"]:
            raise AssertionError(f"{rec['id']}: source_body_sha256 mismatch")
        rels = rec["relocations"]
        cmp_res = compare(cb, tb, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"{rec['id']}: verification failed")
        if cmp_res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise AssertionError(f"{rec['id']}: raw_equal_bytes mismatch")
        tot_b += length
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_rels += len(rels)
        if self_test:
            masked = {k for r in rels for k in range(r["offset"], r["offset"] + 4)}
            for pos in range(length):
                if pos in masked:
                    continue
                mut = bytearray(cb)
                mut[pos] ^= 0x01
                if compare(bytes(mut), tb, rels)["relocation_qualified"]:
                    raise AssertionError(f"{rec['id']}: non-reloc flip at {pos} was not rejected")
                flips += 1
            for i, r in enumerate(rels):
                bad = [dict(x) for x in rels]
                bad[i]["offset"] = (r["offset"] + 8) % max(1, length - 4)
                try:
                    if compare(cb, tb, bad)["relocation_qualified"]:
                        raise AssertionError(f"{rec['id']}: shifted reloc {i} was not rejected")
                except ValueError:
                    pass
                shifts += 1
            try:
                compare(cb[:-1], tb, rels)
                raise AssertionError(f"{rec['id']}: truncated source was not rejected")
            except ValueError:
                truncs += 1
    intervals.sort()
    for a, b in zip(intervals, intervals[1:]):
        if a[1] > b[0]:
            raise AssertionError(f"internal overlap: {a} vs {b}")
    return {"fdes": len(records), "bytes": tot_b, "raw_equal_bytes": tot_raw, "relocations": tot_rels,
            "flips_rejected": flips, "shifts_rejected": shifts, "truncations_rejected": truncs}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="recompile and require byte-identical bodies.bin")
    ap.add_argument("--write", action="store_true", help="write bodies.bin and records.json from compiled output")
    ap.add_argument("--self-test", action="store_true", help="run byte-flip, +8 reloc-shift and truncation controls")
    ap.add_argument("--jemalloc-deps", type=Path, default=None)
    ap.add_argument("--target-dir", type=Path, default=None)
    ap.add_argument("--write-delta", type=Path, default=None)
    args = ap.parse_args()
    if args.rebuild or args.write or args.write_delta is not None:
        jem = args.jemalloc_deps
        if jem is None:
            d = REPO_ROOT / "work" / "i5391" / "target-probe-b1" / "release" / "deps"
            if d.is_dir() and list(d.glob("libtikv_jemallocator-*.rlib")):
                jem = d
        doc, bodies_bytes, _ = build_packet(jemalloc_deps=jem, target_dir=args.target_dir,
                                            write_outputs=args.write, delta_out=args.write_delta)
        if not args.write and BODIES_PATH.is_file() and BODIES_PATH.read_bytes() != bodies_bytes:
            raise AssertionError("rebuilt bodies.bin differs from archived bodies.bin")
        sm = doc["summary"]
        print(f"REBUILD OK: {sm['matched_fdes']}/{len(TARGETS)} FDEs, {sm['matched_bytes']} B, "
              f"{sm['raw_equal_bytes']} raw-equal B, {sm['relocation_count']} relocs, 0 non-reloc diffs, "
              f"bodies_sha256={doc['bodies_sha256']}")
    res = verify_saved(self_test=args.self_test)
    tag = "PASS" if args.self_test else "CHECK OK"
    extra = (f"; controls: {res['flips_rejected']} byte flips, {res['shifts_rejected']} reloc shifts, "
             f"{res['truncations_rejected']} truncations rejected") if args.self_test else ""
    print(f"{tag}: {res['fdes']}/{len(TARGETS)} FDEs verified ({res['bytes']} B, {res['raw_equal_bytes']} raw-equal B, "
          f"{res['relocations']} relocs, 0 non-reloc diffs{extra})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
