#!/usr/bin/env python3
"""RE-007 Wave 1 static relocation-qualified comparison of 6 node #115 first-party risk FDEs.

Reads the captured binary as data only and never runs it.
Usage: python3 verify.py            offline check of committed bodies.bin & records.json + 18 negative controls
       python3 verify.py --rebuild  also rebuild twice under empty CARGO_HOME and verify byte-identical output
       python3 verify.py --write    rebuild twice and rewrite bodies.bin and records.json
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "src/node115-risk-serde-visitors"
SOURCES = [
    CRATE + "/Cargo.toml",
    CRATE + "/Cargo.lock",
    CRATE + "/src/lib.rs",
]
BUILD = ["cargo", "+1.95.0", "rustc", "-q", "--release", "--locked", "--offline", "--", "--emit=obj"]
RELOC_WIDTHS = {2: 4, 4: 4, 9: 4, 42: 4}

WINDOWS = [
    {
        "id": "node115-risk-outcome-visitor-rmp-3bde060",
        "symbol_key": "outcome_visit_str_rmp",
        "start": 0x3bde060,
        "end": 0x3bde2fa,
        "role": "OutcomeTracker FieldVisitor::visit_str (21 short keys + Ignore, RMP error niche)",
    },
    {
        "id": "node115-risk-outcome-visitor-json-3bde300",
        "symbol_key": "outcome_visit_str_json",
        "start": 0x3bde300,
        "end": 0x3bde59a,
        "role": "OutcomeTracker FieldVisitor::visit_str (21 short keys + Ignore, JSON error tag)",
    },
    {
        "id": "node115-risk-spot-visitor-bytes-rmp-3bde5a0",
        "symbol_key": "spot_visit_bytes_rmp",
        "start": 0x3bde5a0,
        "end": 0x3bdedda,
        "role": "SpotClearinghouse FieldVisitor::visit_bytes (14 fields + Ignore, RMP error niche)",
    },
    {
        "id": "node115-risk-spot-visitor-str-json-3bdede0",
        "symbol_key": "spot_visit_str_json",
        "start": 0x3bdede0,
        "end": 0x3bdf04a,
        "role": "SpotClearinghouse FieldVisitor::visit_str (14 fields + Ignore, JSON error tag)",
    },
    {
        "id": "node115-risk-spot-visitor-str-rmp-3bdf050",
        "symbol_key": "spot_visit_str_rmp",
        "start": 0x3bdf050,
        "end": 0x3bdf2ba,
        "role": "SpotClearinghouse FieldVisitor::visit_str (14 fields + Ignore, RMP error niche)",
    },
    {
        "id": "node115-risk-logdata-expecting-5b09390",
        "symbol_key": "log_data_expecting",
        "start": 0x5b09390,
        "end": 0x5b093a9,
        "role": "LogData Expected::expecting (writes \"struct LogData\")",
    },
]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def elf_sections_full(blob: bytes):
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    entsize, count, strndx = struct.unpack_from("<HHH", blob, 0x3A)
    rows = []
    for i in range(count):
        name, kind, flags, addr, off, size, link, info, _a, _e = struct.unpack_from(
            "<IIQQQQIIQQ", blob, shoff + i * entsize)
        rows.append({"name_off": name, "type": kind, "flags": flags, "addr": addr,
                     "offset": off, "size": size, "link": link, "info": info})
    strtab = rows[strndx]
    for r in rows:
        s = strtab["offset"] + r["name_off"]
        r["name"] = blob[s:blob.index(b"\0", s)].decode()
    return rows


def build_once():
    with tempfile.TemporaryDirectory(prefix="node115-risk-w1-") as tmp, \
         tempfile.TemporaryDirectory(prefix="node115-risk-w1-home-") as chome:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_HOME=chome)
        subprocess.run(BUILD, cwd=ROOT / CRATE, env=env, check=True, capture_output=True)
        objs = sorted((Path(tmp) / "release" / "deps").glob("node115_risk_serde_visitors-*.o"))
        require(len(objs) == 1, f"expected 1 object, got {objs}")
        obj = objs[0].read_bytes()
    osecs = elf_sections_full(obj)
    symtab = next(s for s in osecs if s["type"] == 2)
    strtab = osecs[symtab["link"]]
    syms = []
    for pos in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _o, shndx, val, sz = struct.unpack_from("<IBBHQQ", obj, pos)
        s = strtab["offset"] + name
        syms.append((obj[s:obj.index(b"\0", s)].decode(), info, shndx, val, sz))
    relas = {}
    for sec in osecs:
        if sec["type"] != 4:
            continue
        es = []
        for pos in range(sec["offset"], sec["offset"] + sec["size"], 24):
            off, rinfo, add = struct.unpack_from("<QQq", obj, pos)
            es.append((off, rinfo & 0xFFFFFFFF, add, syms[rinfo >> 32][0]))
        relas[sec["info"]] = es
    out = {}
    for w in WINDOWS:
        key = w["symbol_key"]
        hits = [(n, sh, v, sz) for n, info, sh, v, sz in syms if (info & 0xF) == 2 and key in n and sz > 0]
        require(len(hits) == 1, f"expected 1 symbol for {key}, got {hits}")
        sym_name, sh, v, sz = hits[0]
        sec = osecs[sh]
        code = obj[sec["offset"] + v:sec["offset"] + v + sz]
        fields = []
        for off, rt, ad, rsym in sorted(relas.get(sh, [])):
            if v <= off < v + sz:
                require(rt in RELOC_WIDTHS, f"unsupported reloc type {rt}")
                fields.append({"offset": off - v, "width": RELOC_WIDTHS[rt], "kind": rt, "addend": ad, "symbol": rsym})
        out[w["id"]] = (sym_name, code, fields)
    return out


def negative_controls(code: bytes, target: bytes, relocs: list[dict], image: bytes, file_off: int):
    masked = {i for r in relocs for i in range(r["offset"], r["offset"] + r["width"])}
    free_idx = next(i for i in range(len(code)) if i not in masked)
    flipped = bytearray(code)
    flipped[free_idx] ^= 0x01
    require(not compare(bytes(flipped), target, relocs)["relocation_qualified"], "free-byte flip control failed")
    shifted = image[file_off + 1:file_off + 1 + len(target)]
    require(not compare(code, shifted, relocs)["relocation_qualified"], "shifted-window control failed")
    if relocs:
        require(not compare(code, target, [])["relocation_qualified"], "empty-reloc control failed")
    return {"free_byte_flip_offset": free_idx, "controls_rejected": 3 if relocs else 2}


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target digest")
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = {s["name"]: s for s in sections(image)}[".text"]
    delta = text["offset"] - text["address"]
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")

    first = build_once()
    require(first == build_once(), "non-deterministic rebuild")

    bodies = bytearray()
    records = []
    for w in WINDOWS:
        start, end = w["start"], w["end"]
        fde = fdes[start]
        require(fde["end"] == end, f"FDE end mismatch at {start:#x}")
        target = image[start + delta:end + delta]
        sym_name, code, relocs = first[w["id"]]
        require(len(code) == end - start, f"extent mismatch {w['id']}: {len(code)} vs {end - start}")
        cmp_res = compare(code, target, relocs)
        require(cmp_res["relocation_qualified"], f"failed to qualify {w['id']}")
        require(cmp_res["non_relocation_difference_offsets"] == [], f"non-reloc diffs in {w['id']}")
        ctrls = negative_controls(code, target, relocs, image, start + delta)
        offset = len(bodies)
        bodies.extend(code)
        records.append({
            "id": w["id"],
            "component": "risk",
            "role": w["role"],
            "function": f"node115_risk_serde_visitors::{w['symbol_key']}",
            "symbol": sym_name,
            "start": start,
            "end": end,
            "fde": fde,
            "file_offset": start + delta,
            "source_offset": offset,
            "built_bytes": len(code),
            "target_fde_bytes": end - start,
            "source_body_sha256": digest(code),
            "target_body_sha256": digest(target),
            "status": "relocation-qualified",
            "relocation_qualified": True,
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "non_relocation_bytes": cmp_res["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "relocation_bytes": cmp_res["relocation_bytes"],
            "relocations": relocs,
            "negative_controls": ctrls,
        })
    doc = {
        "work_item": HERE.name,
        "target": NODE,
        "target_sha256": SHA,
        "component": "risk",
        "crate": CRATE,
        "compiler": version,
        "build": BUILD + ["(cwd " + CRATE + ", empty CARGO_HOME)"],
        "sources": {p: digest((ROOT / p).read_bytes()) for p in SOURCES},
        "summary": {
            "window_count": len(records),
            "total_bytes": sum(r["built_bytes"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
            "relocation_count": sum(len(r["relocations"]) for r in records),
            "negative_controls_rejected": sum(r["negative_controls"]["controls_rejected"] for r in records),
        },
        "records": records,
    }
    return bytes(bodies), doc


def check_committed():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target digest")
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = {s["name"]: s for s in sections(image)}[".text"]
    delta = text["offset"] - text["address"]
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    require(doc["target_sha256"] == SHA, "doc target digest")
    bodies = (HERE / "bodies.bin").read_bytes()
    for name, want in doc["sources"].items():
        require(digest((ROOT / name).read_bytes()) == want, f"source digest {name}")
    total_ctrl = 0
    for rec in doc["records"]:
        start, end = rec["start"], rec["end"]
        require(fdes[start]["end"] == end, f"FDE bounds {rec['id']}")
        code = bodies[rec["source_offset"]:rec["source_offset"] + rec["built_bytes"]]
        target = image[start + delta:end + delta]
        require(len(code) == end - start and digest(code) == rec["source_body_sha256"], f"body digest {rec['id']}")
        require(digest(target) == rec["target_body_sha256"], f"target digest {rec['id']}")
        cmp_res = compare(code, target, rec["relocations"])
        require(cmp_res["relocation_qualified"] and cmp_res["non_relocation_difference_offsets"] == [], f"compare {rec['id']}")
        ctrls = negative_controls(code, target, rec["relocations"], image, start + delta)
        total_ctrl += ctrls["controls_rejected"]
    return doc, total_ctrl


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.write or args.rebuild:
        bodies, doc = measure()
        text = json.dumps(doc, indent=2) + "\n"
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "records.json").write_text(text)
        require((HERE / "bodies.bin").read_bytes() == bodies, "bodies.bin drift")
        require((HERE / "records.json").read_text() == text, "records.json drift")
    doc, total_ctrl = check_committed()
    s = doc["summary"]
    print(f"{HERE.name} {SHA}: {s['window_count']} FDEs, {s['total_bytes']}/{s['total_bytes']} B relocation-qualified "
          f"({s['raw_equal_bytes']} B raw-equal, {s['relocation_count']} relocs, 0 diffs, "
          f"{total_ctrl}/{total_ctrl} negative controls rejected)"
          + (", rebuilt twice identical under empty CARGO_HOME" if args.write or args.rebuild else ""))
