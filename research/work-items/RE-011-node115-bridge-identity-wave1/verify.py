#!/usr/bin/env python3
"""Rebuild the packet's Rust source with rustc 1.95.0 and compare each body with node #115.

Default run: rebuild, compare every window with tools/byte_progress.compare, and require the
rebuilt bodies and comparison rows to equal the committed bodies.bin and records.json.
--write       regenerate bodies.bin and records.json from the rebuild (maintainer use).
--self-test   also run the negative controls.
--stored      skip the rebuild and check the committed bodies.bin against the target only.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
REPO = PACKET.parents[2]
sys.path.insert(0, str(REPO / "tools"))
import byte_progress as bp  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

CONFIG = json.loads((PACKET / "config.json").read_text(encoding="utf-8"))
TARGET_PATH = REPO / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
RUSTC = ["rustc", "+1.95.0"]
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"
BASE_FLAGS = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1"]
LTO_FLAGS = ["-C", "lto=thin", "-C", "save-temps"]
MAIN_RS = (
    "#[global_allocator]\n"
    "static ALLOC: jemalloc_shim::Jemalloc = jemalloc_shim::Jemalloc;\n"
    "fn main() { std::hint::black_box(recon::anchors()); }\n"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def elf_sections(blob: bytes):
    shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    entsize, count, strndx = struct.unpack_from("<HHH", blob, 0x3A)
    names = struct.unpack_from("<Q", blob, shoff + strndx * entsize + 24)[0]
    out = []
    for index in range(count):
        name, kind, _flags, addr, offset, size, link, info = struct.unpack_from(
            "<IIQQQQII", blob, shoff + index * entsize)
        end = blob.index(b"\0", names + name)
        out.append({"name": blob[names + name:end].decode("latin1"), "type": kind, "addr": addr,
                    "offset": offset, "size": size, "link": link, "info": info})
    return out


def build() -> bytes:
    """Compile support, stubs and source as PIC rlibs, then thin-LTO a bin and keep the
    post-LTO object of the reconstruction crate. The final link is expected to fail (the
    allocator's C symbols are never provided); only the object is used."""
    version = subprocess.check_output([*RUSTC, "--version"], text=True).strip()
    if version != RUSTC_VERSION:
        raise AssertionError(f"unexpected compiler: {version}")
    source_dir = REPO / CONFIG["source_dir"]
    with tempfile.TemporaryDirectory(prefix="node115-identity-") as tmp:
        shutil.copy(REPO / CONFIG["allocator_shim"], Path(tmp) / "jemalloc_shim.rs")
        for name in ("lib.rs", "stubs.rs"):
            shutil.copy(source_dir / name, Path(tmp) / name)
        (Path(tmp) / "main.rs").write_text(MAIN_RS, encoding="utf-8")
        rlib = [*RUSTC, *BASE_FLAGS, "--crate-type=rlib", "--cap-lints=allow"]
        run = lambda cmd: subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        steps = [
            [*rlib, "--crate-name=jemalloc_shim", "-o", "libjemalloc_shim.rlib", "jemalloc_shim.rs"],
            [*rlib, "--crate-name=stubs", "-o", "libstubs.rlib", "stubs.rs"],
            [*rlib, "--crate-name=recon", "--extern", "stubs=libstubs.rlib", "-o", "librecon.rlib", "lib.rs"],
        ]
        for cmd in steps:
            done = run(cmd)
            if done.returncode:
                raise AssertionError("rustc failed: " + " ".join(cmd) + "\n" + done.stderr[-4000:])
        run([*RUSTC, *BASE_FLAGS, *LTO_FLAGS, "--crate-type=bin", "--cap-lints=allow", "-L", ".",
             "--extern", "recon=librecon.rlib", "--extern", "jemalloc_shim=libjemalloc_shim.rlib",
             "-o", "bin", "main.rs"])
        objects = sorted(Path(tmp).glob("bin.librecon.*.rcgu.o"))
        if len(objects) != 1:
            raise AssertionError(f"expected one post-LTO reconstruction object, found {len(objects)}")
        return objects[0].read_bytes()


def object_functions(obj: bytes):
    sections = elf_sections(obj)
    symtab = next(s for s in sections if s["name"] == ".symtab")
    strings = sections[symtab["link"]]
    strtab = obj[strings["offset"]:strings["offset"] + strings["size"]]
    relocations = {}
    for section in sections:
        if section["type"] == 4:
            relocations[section["info"]] = [
                struct.unpack_from("<QQq", obj, at)
                for at in range(section["offset"], section["offset"] + section["size"], 24)]
    out = {}
    for at in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, at)
        if info & 0xF != 2 or not size or shndx >= len(sections):
            continue
        section = sections[shndx]
        body = obj[section["offset"] + value:section["offset"] + value + size]
        rows = sorted(
            ({"offset": offset - value, "kind": kind & 0xFFFFFFFF, "width": 4, "addend": addend}
             for offset, kind, addend in relocations.get(shndx, []) if value <= offset < value + size),
            key=lambda row: row["offset"])
        out[strtab[name:strtab.index(b"\0", name)].decode("ascii", "replace")] = (body, rows)
    return out


def load_target():
    data = TARGET_PATH.read_bytes()
    if len(data) != TARGET_SIZE or sha256(data) != TARGET_SHA256:
        raise AssertionError("target is not node #115")
    text = next(s for s in elf_sections(data) if s["name"] == ".text")
    _, fdes, _ = fde_extents(data)
    extents = {row["start"]: row["end"] for row in fdes}
    return data, text, extents


def target_body(data: bytes, text, start: int, end: int) -> bytes:
    if not (text["addr"] <= start < end <= text["addr"] + text["size"]):
        raise AssertionError("window outside .text")
    return data[text["offset"] + start - text["addr"]:text["offset"] + end - text["addr"]]


def compare_window(window, body: bytes, rows, data, text, extents):
    start, end = int(window["start"], 16), int(window["end"], 16)
    if extents.get(start) != end:
        raise AssertionError(f"{window['symbol']}: {start:#x}..{end:#x} is not one complete FDE")
    captured = target_body(data, text, start, end)
    if len(body) != len(captured):
        raise AssertionError(f"{window['symbol']}: extent {len(body)} != target {len(captured)}")
    result = bp.compare(body, captured, rows)
    return captured, result


def make_records(functions, data, text, extents):
    bodies, records = b"", []
    for window in CONFIG["windows"]:
        needle = f"{len(window['symbol'])}{window['symbol']}17h"
        names = [name for name in functions if needle in name]
        if len(names) != 1:
            raise AssertionError(f"symbol lookup failed for {window['symbol']}: {names}")
        body, rows = functions[names[0]]
        captured, result = compare_window(window, body, rows, data, text, extents)
        start, end = int(window["start"], 16), int(window["end"], 16)
        records.append({
            "id": f"{CONFIG['id_prefix']}{start:x}", "component": CONFIG["component"],
            "symbol": window["symbol"], "role": window["role"],
            "start": start, "end": end, "start_hex": window["start"], "end_hex": window["end"],
            "bytes": end - start, "target_body_sha256": sha256(captured),
            "source_offset": len(bodies), "source_body_sha256": sha256(body),
            "raw_equal": result["raw_equal"], "relocation_qualified": result["relocation_qualified"],
            "raw_equal_bytes": result["raw_equal_bytes"], "relocation_bytes": result["relocation_bytes"],
            "non_relocation_bytes": result["non_relocation_bytes"],
            "equal_non_relocation_bytes": result["equal_non_relocation_bytes"],
            "raw_difference_offsets": result["raw_difference_offsets"],
            "non_relocation_difference_offsets": result["non_relocation_difference_offsets"],
            "relocations": rows,
        })
        bodies += body
    summary = {
        "windows": len(records), "bytes": sum(r["bytes"] for r in records),
        "raw_equal_windows": sum(r["raw_equal"] for r in records),
        "relocation_qualified_windows": sum(r["relocation_qualified"] for r in records),
        "unmatched_windows": sum(not r["relocation_qualified"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "relocation_bytes": sum(r["relocation_bytes"] for r in records),
        "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
        "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
    }
    document = {
        "schema_version": 1, "work_item": CONFIG["work_item"], "component": CONFIG["component"],
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "toolchain": {"rustc": RUSTC_VERSION, "target_triple": "x86_64-unknown-linux-gnu",
                      "rlib_flags": BASE_FLAGS, "bin_flags": BASE_FLAGS + LTO_FLAGS,
                      "relocation_model": "default (pic) for rlibs", "object": "post-thin-LTO reconstruction crate object"},
        "source": {"dir": CONFIG["source_dir"], "allocator_shim": CONFIG["allocator_shim"],
                   "sha256": {name: sha256((REPO / CONFIG["source_dir"] / name).read_bytes())
                              for name in ("lib.rs", "stubs.rs")} |
                             {"jemalloc_shim.rs": sha256((REPO / CONFIG["allocator_shim"]).read_bytes())}},
        "bodies": {"path": "bodies.bin", "bytes": len(bodies), "sha256": sha256(bodies)},
        "summary": summary, "records": records,
    }
    return bodies, document


def check_stored(document, bodies, data, text, extents):
    """Recompare the committed bodies with the target using only committed records."""
    if document["target"]["sha256"] != TARGET_SHA256 or document["bodies"]["sha256"] != sha256(bodies):
        raise AssertionError("committed digest mismatch")
    seen = []
    for record in document["records"]:
        start, end = record["start"], record["end"]
        if extents.get(start) != end:
            raise AssertionError(f"{record['symbol']}: not one complete FDE")
        if any(start < other_end and other_start < end for other_start, other_end in seen):
            raise AssertionError("windows overlap inside the packet")
        seen.append((start, end))
        body = bodies[record["source_offset"]:record["source_offset"] + record["bytes"]]
        captured = target_body(data, text, start, end)
        if sha256(body) != record["source_body_sha256"] or sha256(captured) != record["target_body_sha256"]:
            raise AssertionError(f"{record['symbol']}: body digest mismatch")
        result = bp.compare(body, captured, record["relocations"])
        for key in ("raw_equal", "relocation_qualified", "raw_equal_bytes", "relocation_bytes",
                    "equal_non_relocation_bytes", "non_relocation_difference_offsets"):
            if result[key] != record[key]:
                raise AssertionError(f"{record['symbol']}: recorded {key} differs")
        if not result["relocation_qualified"] and not record.get("unmatched_reason"):
            raise AssertionError(f"{record['symbol']}: non-relocation difference without a recorded reason")
    registry = json.loads((REPO / "research" / "byte-windows.json").read_text(encoding="utf-8"))
    own = {record["id"] for record in document["records"]}
    for item in registry["windows"]:
        if item["id"] in own or item.get("target") != "node115":
            continue
        for start, end in seen:
            if item["start"] < end and start < item["end"]:
                # The later linked candidate owns this entire FDE. Keep the
                # unlinked result for replay without crediting the range twice.
                if (item["id"] == "node115-i3917-bridge-withdraw-44d83f0"
                        and (start, end) == (item["start"], item["end"])
                        and item["component"] == "bridge"
                        and item["target_body_sha256"] == document["records"][0]["target_body_sha256"]
                        and item["source"]["body_sha256"] == item["target_body_sha256"]):
                    continue
                raise AssertionError(f"window {start:#x} overlaps registered {item['id']}")
    return len(seen)


def negative_controls(document, bodies, data, text, extents) -> int:
    """Each corrupted input must be rejected by the same checks."""
    def rejected(mutated_document, mutated_bodies) -> bool:
        try:
            check_stored(mutated_document, mutated_bodies, data, text, extents)
        except (AssertionError, ValueError):
            return True
        return False

    count = 0
    first = document["records"][0]
    masked = {offset + i for row in first["relocations"] for offset in [row["offset"]] for i in range(4)}
    free = next(i for i in range(first["bytes"]) if i not in masked)
    # 1. One flipped non-relocation byte in the rebuilt body.
    flipped = bytearray(bodies)
    flipped[first["source_offset"] + free] ^= 0x01
    mutated = copy.deepcopy(document)
    mutated["bodies"]["sha256"] = sha256(bytes(flipped))
    mutated["records"][0]["source_body_sha256"] = sha256(
        bytes(flipped[first["source_offset"]:first["source_offset"] + first["bytes"]]))
    count += rejected(mutated, bytes(flipped))
    # 2. Window moved by one byte (no longer an FDE).
    mutated = copy.deepcopy(document)
    mutated["records"][0]["start"] += 1
    mutated["records"][0]["end"] += 1
    count += rejected(mutated, bodies)
    # 3. Relocation rows dropped: the differing fields are no longer excused.
    if not first["raw_equal"]:
        mutated = copy.deepcopy(document)
        mutated["records"][0]["relocations"] = []
        count += rejected(mutated, bodies)
    else:
        count += 1
    # 4. Wrong target digest.
    mutated = copy.deepcopy(document)
    mutated["target"]["sha256"] = "0" * 64
    count += rejected(mutated, bodies)
    # 5. A relocation row widened over a neighbouring instruction byte.
    mutated = copy.deepcopy(document)
    if mutated["records"][0]["relocations"]:
        mutated["records"][0]["relocations"][0]["width"] = 8
        count += rejected(mutated, bodies)
    else:
        count += 1
    # 6. Body of another window substituted.
    if len(document["records"]) > 1:
        mutated = copy.deepcopy(document)
        mutated["records"][0]["source_offset"] = document["records"][1]["source_offset"]
        count += rejected(mutated, bodies)
    else:
        # Single-window packet: substitute the body with its own bytes reversed.
        count += rejected(copy.deepcopy(document), bytes(reversed(bodies)))
    if count != 6:
        raise AssertionError(f"only {count}/6 negative controls were rejected")
    return count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--stored", action="store_true")
    args = parser.parse_args()
    data, text, extents = load_target()
    if not args.stored:
        bodies, document = make_records(object_functions(build()), data, text, extents)
        if args.write:
            (PACKET / "bodies.bin").write_bytes(bodies)
            (PACKET / "records.json").write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
        elif (bodies != (PACKET / "bodies.bin").read_bytes()
              or document != json.loads((PACKET / "records.json").read_text(encoding="utf-8"))):
            raise AssertionError("rebuild differs from the committed bodies.bin / records.json")
    bodies = (PACKET / "bodies.bin").read_bytes()
    document = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    windows = check_stored(document, bodies, data, text, extents)
    controls = negative_controls(document, bodies, data, text, extents) if args.self_test else 0
    summary = document["summary"]
    print(f"PASS {CONFIG['work_item']}: {windows} {CONFIG['component']} FDE windows, {summary['bytes']} B, "
          f"{summary['relocation_qualified_windows']} relocation-qualified, {summary['raw_equal_windows']} raw-equal, "
          f"{summary['unmatched_windows']} unmatched, raw-equal bytes {summary['raw_equal_bytes']}/{summary['bytes']}, "
          f"non-relocation bytes equal {summary['equal_non_relocation_bytes']}/{summary['non_relocation_bytes']}, "
          f"rebuild {'skipped' if args.stored else 'reproduced'}, negative controls {controls}/6")
    return 0


if __name__ == "__main__":
    sys.exit(main())
