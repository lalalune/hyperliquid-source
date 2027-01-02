#!/usr/bin/env python3
"""Offline verifier and deterministic builder for Node #115 risk Position Batch 1.

Targets Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Pure Python standard library (no pyelftools or capstone). Does not execute hl-node.

Usage:
  python3 -B verify.py --check     verify committed bodies.bin/records.json + negative controls
  python3 -B verify.py --rebuild   also recompile offline/locked twice and require identical bodies
  python3 -B verify.py --write     recompile twice, rewrite bodies.bin/records.json, then verify
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import fde_extents as fe  # noqa: E402

TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = HERE / "crate"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

SPECS = [
    {
        "id": "node115-agy-risk-position-rmp-vec-448a480",
        "label": "Position::serialize rmp_serde owned Vec<u8> writer",
        "start": 0x448A480,
        "end": 0x448AA2B,
        "bin": "pos_rmp",
        "symbol_match": "Position",
        "extra_rustc": ["-C", "llvm-args=-inline-threshold=200"],
    },
    {
        "id": "node115-agy-risk-position-rmp-ref-448aa30",
        "label": "Position::serialize rmp_serde &mut Vec<u8> writer",
        "start": 0x448AA30,
        "end": 0x448AE1A,
        "bin": "pos_rmp",
        "symbol_match": "Position",
        "extra_rustc": ["-C", "llvm-args=-inline-threshold=200"],
    },
    {
        "id": "node115-agy-risk-position-merge-448b9d0",
        "label": "Position::merge saturating weighted entry and funding merge",
        "start": 0x448B9D0,
        "end": 0x448BC2C,
        "bin": "pos_merge",
        "symbol_match": "position_merge",
        "extra_rustc": [],
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(blob: bytes):
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    rows = []
    for i in range(e_shnum):
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link, sh_info, _, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize)
        )
        rows.append(
            {
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_off,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr_off = rows[e_shstrndx]["offset"]
    for row in rows:
        st = shstr_off + row["name_off"]
        row["name"] = blob[st : blob.index(b"\0", st)].decode("utf-8", errors="replace")
    return rows


def read_target_text():
    blob = TARGET.read_bytes()
    digest = sha256_bytes(blob)
    if digest != TARGET_SHA256:
        raise SystemExit(f"Target SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(blob)
    text = next(s for s in secs if s["name"] == ".text")
    _, fde_rows, _ = fe.fde_extents(blob)
    fde_map = {r["start"]: r for r in fde_rows}
    return blob, text, fde_map


def read_object_functions(obj_path: Path):
    blob = obj_path.read_bytes()
    secs = parse_elf_sections(blob)
    names = [s["name"] for s in secs]
    if ".symtab" not in names or ".strtab" not in names:
        return []
    sym_sec = secs[names.index(".symtab")]
    str_sec = secs[names.index(".strtab")]
    rela_by_target = {}
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            rela_by_target[s["info"]] = s
    sym_count = sym_sec["size"] // sym_sec["entsize"]
    sym_names = []
    for idx in range(sym_count):
        pos = sym_sec["offset"] + idx * sym_sec["entsize"]
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", blob, pos)
        st = str_sec["offset"] + st_name
        nm = blob[st : blob.index(b"\0", st)].decode("utf-8", errors="replace")
        sym_names.append((nm, st_info, st_shndx, st_val, st_size))

    funcs = []
    for nm, st_info, st_shndx, st_val, st_size in sym_names:
        if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= len(secs):
            continue
        sec = secs[st_shndx]
        body = blob[sec["offset"] + st_val : sec["offset"] + st_val + st_size]
        relocs = []
        rela = rela_by_target.get(st_shndx)
        if rela is not None:
            r_count = rela["size"] // rela["entsize"]
            for ri in range(r_count):
                rpos = rela["offset"] + ri * rela["entsize"]
                r_off, r_info, r_add = struct.unpack_from("<QQq", blob, rpos)
                off = r_off - st_val
                if 0 <= off < st_size:
                    r_sym = r_info >> 32
                    r_type = r_info & 0xFFFFFFFF
                    sym_nm = sym_names[r_sym][0] if r_sym < len(sym_names) else ""
                    if not sym_nm and r_sym < len(sym_names):
                        tsh = sym_names[r_sym][2]
                        if tsh < len(secs):
                            sym_nm = secs[tsh]["name"]
                    relocs.append(
                        {
                            "offset": off,
                            "length": 4,
                            "kind": r_type,
                            "addend": r_add,
                            "symbol": sym_nm,
                        }
                    )
        relocs.sort(key=lambda r: r["offset"])
        funcs.append({"symbol": nm, "body": body, "relocations": relocs, "object": obj_path.name})
    return funcs


def build_once(target_dir: Path):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_NET_OFFLINE="true")
    extracted = []
    built_bins = set()
    for spec in SPECS:
        bkey = (spec['bin'], tuple(spec["extra_rustc"]))
        if bkey not in built_bins:
            for stale in sorted(glob.glob(str(target_dir / "release" / "deps" / f"{spec['bin']}*"))):
                Path(stale).unlink(missing_ok=True)
            cmd = [
                "cargo",
                "+1.95.0",
                "rustc",
                "--release",
                "--offline",
                "--locked",
                "--bin",
                spec['bin'],
                "-q",
                "--",
                "-C",
                "save-temps",
            ] + spec["extra_rustc"]
            subprocess.run(cmd, cwd=CRATE, env=env, check=True)
            built_bins.add(bkey)

        expected_len = spec["end"] - spec["start"]
        matches = []
        for obj in sorted((target_dir / "release" / "deps").glob(f"{spec['bin']}*.rcgu.o")):
            for fn in read_object_functions(obj):
                if spec["symbol_match"] in fn["symbol"] and len(fn["body"]) == expected_len:
                    matches.append(fn)
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected 1 match for {spec['id']} ({expected_len} B), found {len(matches)}"
            )
        extracted.append((spec, matches[0]))
    return extracted


def verify_records(records_doc: dict, bodies_blob: bytes, blob: bytes, text: dict, fde_map: dict):
    assert records_doc["target_sha256"] == TARGET_SHA256
    assert records_doc['bodies_sha256'] == sha256_bytes(bodies_blob)
    total_bytes = 0
    total_raw = 0
    total_fixed = 0
    total_relocs = 0
    total_flips = 0
    for rec in records_doc['records']:
        start = rec["start"]
        end = rec["end"]
        length = end - start
        fde = fde_map.get(start)
        assert fde is not None, f"Missing FDE at {hex(start)}"
        assert fde['start'] == start and fde['end'] == end, (
            f"FDE mismatch for {hex(start)}: {hex(fde['start'])}..{hex(fde['end'])} vs {hex(start)}..{hex(end)}"
        )
        foff = text["offset"] + (start - text["addr"])
        target_bytes = blob[foff : foff + length]
        assert sha256_bytes(target_bytes) == rec["target_body_sha256"]

        src_off = rec["source_offset"]
        body = bodies_blob[src_off : src_off + length]
        assert sha256_bytes(body) == rec["source_body_sha256"]

        relocs = [
            {"offset": r["offset"], "length": r["length"], "kind": r["kind"], "addend": r["addend"]}
            for r in rec["relocations"]
        ]
        res = bp.compare(body, target_bytes, relocs)
        assert res["relocation_qualified"] is True, f"Not qualified: {rec['id']}: {res}"
        assert res["non_relocation_difference_offsets"] == []
        assert res["bytes"] == length
        assert res['raw_equal_bytes'] == rec["raw_equal_bytes"]
        assert res['non_relocation_bytes'] == rec["non_relocation_bytes"]

        # Negative control 1: every non-relocation byte bit-flip must fail qualification
        reloc_offsets = set()
        for r in relocs:
            for k in range(r["offset"], r["offset"] + r["length"]):
                reloc_offsets.add(k)
        for pos in range(length):
            if pos in reloc_offsets:
                continue
            mut = bytearray(body)
            mut[pos] ^= 0x01
            mres = bp.compare(bytes(mut), target_bytes, relocs)
            assert mres["relocation_qualified"] is False, (
                f"Flip control failed at {rec['id']}+{pos}"
            )
            total_flips += 1

        # Negative control 2: dropping one relocation whose bytes differ must fail
        diff_reloc_idx = None
        for idx, r in enumerate(relocs):
            o = r["offset"]
            if body[o : o + r["length"]] != target_bytes[o : o + r["length"]]:
                diff_reloc_idx = idx
                break
        assert diff_reloc_idx is not None
        dropped = relocs[:diff_reloc_idx] + relocs[diff_reloc_idx + 1 :]
        dres = bp.compare(body, target_bytes, dropped)
        assert dres["relocation_qualified"] is False, f"Reloc-drop control failed for {rec['id']}"

        # Negative control 3: shifted target window (+1 byte) must fail
        shifted_target = blob[foff + 1 : foff + 1 + length]
        sres = bp.compare(body, shifted_target, relocs)
        assert sres["relocation_qualified"] is False, f"Shift control failed for {rec['id']}"

        total_bytes += length
        total_raw += res['raw_equal_bytes']
        total_fixed += res['non_relocation_bytes']
        total_relocs += len(relocs)
        print(
            f"PASS {rec['id']}: {hex(start)}..{hex(end)} ({length} B) "
            f"raw={res['raw_equal_bytes']}/{length} "
            f"fixed={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} "
            f"relocs={len(relocs)}"
        )

    print(
        f"SUMMARY: {len(records_doc['records'])} FDEs, {total_bytes} B total, "
        f"{total_raw}/{total_bytes} raw-equal, {total_fixed}/{total_fixed} fixed-equal, "
        f"{total_relocs} relocs, {total_flips} fixed-byte flip controls + "
        f"{len(records_doc['records'])} reloc-drop + {len(records_doc['records'])} shift-window rejected"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="Check committed bodies.bin/records.json")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild twice offline and compare")
    ap.add_argument("--write", action="store_true", help="Rebuild twice offline and write artifacts")
    ap.add_argument("--target-dir", type=Path, default=None, help="Optional warm cargo target dir for first build")
    args = ap.parse_args()
    if not (args.check or args.rebuild or args.write):
        args.check = True

    blob, text, fde_map = read_target_text()

    if args.write or args.rebuild:
        rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        with tempfile.TemporaryDirectory(prefix="agy-risk-b1-a-") as d1, tempfile.TemporaryDirectory(
            prefix="agy-risk-b1-b-"
        ) as d2:
            t1 = args.target_dir if args.target_dir else Path(d1)
            ex1 = build_once(t1)
            ex2 = build_once(Path(d2))
            bodies_1 = bytearray()
            bodies_2 = bytearray()
            records = []
            for (spec, fn1), (_, fn2) in zip(ex1, ex2):
                assert fn1["body"] == fn2["body"], f"Non-deterministic body for {spec['id']}"
                rel1 = [
                    {"offset": r["offset"], "length": r["length"], "kind": r["kind"], "addend": r["addend"]}
                    for r in fn1["relocations"]
                ]
                rel2 = [
                    {"offset": r["offset"], "length": r["length"], "kind": r["kind"], "addend": r["addend"]}
                    for r in fn2["relocations"]
                ]
                assert rel1 == rel2, f"Non-deterministic relocations for {spec['id']}"
                src_off = len(bodies_1)
                bodies_1.extend(fn1["body"])
                bodies_2.extend(fn2["body"])

                start, end = spec["start"], spec["end"]
                length = end - start
                foff = text["offset"] + (start - text["addr"])
                target_bytes = blob[foff : foff + length]
                res = bp.compare(fn1["body"], target_bytes, rel1)
                assert res["relocation_qualified"] is True, f"Build failed compare: {spec['id']}: {res}"
                records.append(
                    {
                        "id": spec['id'],
                        "component": "risk",
                        "label": spec["label"],
                        "start": start,
                        "end": end,
                        "length": length,
                        "bin": spec['bin'],
                        "extra_rustc": spec["extra_rustc"],
                        "symbol": fn1["symbol"],
                        "source_offset": src_off,
                        "source_body_sha256": sha256_bytes(fn1["body"]),
                        "target_body_sha256": sha256_bytes(target_bytes),
                        "raw_equal_bytes": res['raw_equal_bytes'],
                        "non_relocation_bytes": res['non_relocation_bytes'],
                        "equal_non_relocation_bytes": res['equal_non_relocation_bytes'],
                        "relocations": [
                            {
                                "offset": r["offset"],
                                "length": r["length"],
                                "kind": r["kind"],
                                "addend": r["addend"],
                                "symbol": r["symbol"],
                            }
                            for r in fn1["relocations"]
                        ],
                    }
                )
            assert bytes(bodies_1) == bytes(bodies_2)
            doc = {
                "schema_version": 1,
                "target": "node115",
                "target_sha256": TARGET_SHA256,
                "rustc_version": rustc_ver,
                "bodies_sha256": sha256_bytes(bytes(bodies_1)),
                "records": records,
            }
            if args.write:
                BODIES_PATH.write_bytes(bytes(bodies_1))
                RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n")
                print(f"Wrote bodies.bin ({len(bodies_1)} B, sha256={doc['bodies_sha256']}) and records.json")
            else:
                assert BODIES_PATH.read_bytes() == bytes(bodies_1), "Rebuilt bodies.bin differs from committed"
                print(f"Deterministic double-rebuild matches committed bodies.bin ({doc['bodies_sha256']})")

    doc = json.loads(RECORDS_PATH.read_text())
    bodies_blob = BODIES_PATH.read_bytes()
    verify_records(doc, bodies_blob, blob, text, fde_map)


if __name__ == "__main__":
    main()
