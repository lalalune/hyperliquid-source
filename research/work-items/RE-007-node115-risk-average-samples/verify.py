#!/usr/bin/env python3
"""Rebuild the independently authored Rust of this packet and byte-compare it with node #115.

Reads packet.json, which names the workspace directory and the compared function,
compiles the workspace of crate hl_avs_l1 and the hl_avs_bin binary (tikv-jemallocator
0.6.0 global allocator, vendored in-repo) with rustc 1.95.0, v0 symbol mangling, ThinLTO and -C save-temps, extracts
the named function and its relocations from the post-ThinLTO codegen-unit objects and
compares it with the complete node #115 FDE extent at the recorded address using
tools/byte_progress.compare. Every masked call field must select the node #115 address
recorded for its built symbol (EXPECTED_CALLS), so masking cannot hide a different callee.

  verify.py            offline check of the committed bodies.bin and records.json
  verify.py --rebuild  also recompile and require byte-identical bodies
  verify.py --write    recompile and rewrite bodies.bin and records.json
  verify.py --report   also print every masked field and what it selects

Nothing here runs the captured node. Target bytes are read only to compare.
"""
from __future__ import annotations

import argparse
import os
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = ["rustc", "+1.95.0"]
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"
CARGO = ["cargo", "+1.95.0", "build", "-q", "--release", "--locked", "--offline", "--bin", "hl_avs_bin"]
MAIN_FLAGS = ["-C", "save-temps", "-C", "symbol-mangling-version=v0"]
PROFILE = dict(opt_level=3, overflow_checks=True, lto="thin", codegen_units="hl_avs_l1: 256, others default")
LOCKED = dict([("tikv-jemallocator", "0.6.0")])
EXPECTED_TARGETS = dict([
    ("0x64df4a0", "GOT slot of the global deallocator (Vec<(u64, u64)> buffer free, normal and unwind paths)"),
])
EXPECTED_CALLS = dict([
    ("5entry", "0x3cd4600"),
    ("10or_default", "0x3f15ab0"),
    ("6update", "0x4525f90"),
    ("_Unwind_Resume", "0x63f0a50"),
])
EXPECTED_LOCATIONS = dict()
EXPECTED_F64 = dict()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sections(blob: bytes):
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    entsize, count, strndx = struct.unpack_from("<HHH", blob, 0x3A)
    rows = []
    for i in range(count):
        name, kind, flags, addr, off, size, link, info, _align, _ent = struct.unpack_from(
            "<IIQQQQIIQQ", blob, shoff + i * entsize)
        rows.append({"name_off": name, "type": kind, "flags": flags, "addr": addr,
                     "offset": off, "size": size, "link": link, "info": info})
    strtab = rows[strndx]
    for row in rows:
        start = strtab["offset"] + row["name_off"]
        row["name"] = blob[start:blob.index(b"\0", start)].decode()
    return rows


class Target:
    def __init__(self):
        self.blob = TARGET.read_bytes()
        if sha(self.blob) != TARGET_SHA256:
            raise SystemExit("target digest differs from node #115")
        self.secs = {s["name"]: s for s in sections(self.blob)}
        self.text = self.secs[".text"]
        self._fdes = None

    def read(self, va: int, size: int) -> bytes:
        text = self.text
        if not (text["addr"] <= va and va + size <= text["addr"] + text["size"]):
            raise ValueError("window outside .text")
        start = text["offset"] + va - text["addr"]
        return self.blob[start:start + size]

    def fde_extent(self, va: int) -> int:
        """Size of the .eh_frame FDE whose initial location is exactly `va`."""
        if self._fdes is None:
            hdr = self.secs[".eh_frame_hdr"]
            frame = self.secs[".eh_frame"]
            data = self.blob[hdr["offset"]:hdr["offset"] + hdr["size"]]
            version, ptr_enc, count_enc, table_enc = data[:4]
            if (version, count_enc, table_enc) != (1, 0x03, 0x3B):
                raise ValueError("unexpected .eh_frame_hdr encoding")
            count, = struct.unpack_from("<I", data, 8)
            table = {}
            for i in range(count):
                loc, fde = struct.unpack_from("<ii", data, 12 + 8 * i)
                table[hdr["addr"] + loc] = hdr["addr"] + fde
            self._fdes = (table, frame)
        table, frame = self._fdes
        if va not in table:
            raise ValueError(f"no FDE starts at {va:#x}")
        off = frame["offset"] + table[va] - frame["addr"]
        length, cie = struct.unpack_from("<Ii", self.blob, off)
        if length in (0, 0xFFFFFFFF) or cie == 0:
            raise ValueError("unexpected FDE header")
        begin, extent = struct.unpack_from("<iI", self.blob, off + 8)
        if table[va] + 8 + begin != va:
            raise ValueError("FDE initial location differs from the lookup table")
        return extent


def build(crate: Path):
    version = subprocess.check_output([*RUSTC, "--version"], text=True).strip()
    if version != RUSTC_VERSION:
        raise SystemExit("need " + RUSTC_VERSION + ", found " + version)
    lock = (crate / "Cargo.lock").read_text()
    for name, ver in LOCKED.items():
        if ("name = \"" + name + "\"\nversion = \"" + ver + "\"") not in lock:
            raise SystemExit("Cargo.lock does not pin " + name + " " + ver)
    with tempfile.TemporaryDirectory(prefix="node115-risk-") as temp:
        env = dict(os.environ, CARGO_TARGET_DIR=temp, RUSTFLAGS=" ".join(MAIN_FLAGS))
        subprocess.check_call([*CARGO, "--manifest-path", str(crate / "Cargo.toml")], env=env)
        objs = sorted((Path(temp) / "release" / "deps").glob("hl_avs_bin-*.hl_avs_l1-*.rcgu.o"))
        if not objs:
            raise SystemExit("no post-ThinLTO hl_avs_l1 codegen-unit objects")
        funcs = {}
        for obj in objs:
            funcs.update(functions(obj.read_bytes()))
        return funcs


def target_location(target, va: int):
    """Decode a relocated core::panic::Location (&str, line, col) in node #115."""
    rela = target.secs[".rela.dyn"]
    addend = None
    for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
        off, info, add = struct.unpack_from("<QQq", target.blob, pos)
        if off == va and info & 0xFFFFFFFF == 8:
            addend = add
    if addend is None:
        raise SystemExit("no RELATIVE relocation at " + hex(va))
    def section(addr):
        return next(x for x in target.secs.values()
                    if x["addr"] <= addr < x["addr"] + x["size"] and x["type"] != 8)
    sec = section(va)
    length, line, col = struct.unpack_from("<QII", target.blob, sec["offset"] + va - sec["addr"] + 8)
    ro = section(addend)
    start = ro["offset"] + addend - ro["addr"]
    return target.blob[start:start + length].decode(), line, col


def data_at(target, va: int, size: int) -> bytes:
    """Bytes of a loaded, file-backed section of node 115 at a virtual address."""
    sec = next(x for x in target.secs.values()
               if x["addr"] and x["addr"] <= va < x["addr"] + x["size"] and x["type"] != 8)
    start = sec["offset"] + va - sec["addr"]
    return target.blob[start:start + size]


def functions(obj: bytes):
    secs = sections(obj)
    symtab = next(s for s in secs if s["type"] == 2)
    strtab = secs[symtab["link"]]
    syms = []
    for pos in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        start = strtab["offset"] + name
        syms.append((obj[start:obj.index(b"\0", start)].decode(), info, shndx, value, size))
    relas = {}
    for sec in secs:
        if sec["type"] == 4:
            relas[sec["info"]] = [struct.unpack_from("<QQq", obj, pos)
                                  for pos in range(sec["offset"], sec["offset"] + sec["size"], 24)]
    out = {}
    for name, info, shndx, value, size in syms:
        if info & 0xF != 2 or size == 0 or shndx >= len(secs):
            continue
        sec = secs[shndx]
        body = obj[sec["offset"] + value:sec["offset"] + value + size]
        rows = [{"offset": off - value, "width": 4, "kind": inf & 0xFFFFFFFF, "addend": add,
                 "symbol": syms[inf >> 32][0] or secs[syms[inf >> 32][2]]["name"]}
                for off, inf, add in relas.get(shndx, []) if value <= off < value + size]
        out[name] = (body, sorted(rows, key=lambda r: r["offset"]))
    return out


def pick(funcs, item):
    """The one v0-mangled symbol that names every fragment in item["symbol"]."""
    hits = [k for k in funcs if k.startswith("_R") and all(part in k for part in item["symbol"])]
    if len(hits) != 1:
        raise ValueError(f"expected one symbol for {item['symbol']}, found {hits}")
    return funcs[hits[0]]


def strip(rows):
    return [{k: v for k, v in row.items() if k not in ("symbol", "resolved")} for row in rows]


def resolve(rows, captured, start):
    """Address each masked field selects in node #115 (S = field - A + P)."""
    for row in rows:
        field, = struct.unpack_from("<i", captured, row["offset"])
        row["resolved"] = f"{field - row['addend'] + start + row['offset']:#x}"
    return rows


def load_config():
    return json.loads((PACKET / "packet.json").read_text())


def make_records(config, target, funcs):
    bodies, records = bytearray(), []
    for item in config["windows"]:
        start = int(item["start"], 16)
        body, relocations = pick(funcs, item)
        extent = target.fde_extent(start)
        record = {"id": item["id"], "function": item["function"], "component": config["component"],
                  "role": item["role"], "attribution": item["attribution"],
                  "dependency": item.get("dependency"),
                  "start": start, "end": start + extent, "start_hex": f"{start:#x}",
                  "end_hex": f"{start + extent:#x}", "target_fde_bytes": extent,
                  "built_bytes": len(body), "source_offset": len(bodies),
                  "source_body_sha256": sha(body),
                  "target_body_sha256": sha(target.read(start, extent))}
        if len(body) == extent:
            resolve(relocations, target.read(start, extent), start)
            result = bp.compare(body, target.read(start, extent), strip(relocations))
            record.update(status="relocation-qualified" if result["relocation_qualified"] else "unmatched",
                          relocations=relocations,
                          **{k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes",
                                                    "non_relocation_bytes", "equal_non_relocation_bytes",
                                                    "raw_equal", "relocation_qualified",
                                                    "non_relocation_difference_offsets")})
            if result["raw_equal"]:
                record["status"] = "raw-equal"
        else:
            record.update(status="unmatched-extent", relocations=None)
        bodies += body
        records.append(record)
    return bytes(bodies), records


def summary(records):
    aligned = [r for r in records if r["relocations"] is not None]
    return {"windows": len(records),
            "target_bytes": sum(r["target_fde_bytes"] for r in records),
            "raw_equal_windows": sum(r["status"] == "raw-equal" for r in records),
            "relocation_qualified_windows": sum(r.get("relocation_qualified", False) for r in records),
            "unmatched_windows": sum(not r.get("relocation_qualified", False) for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in aligned),
            "relocation_bytes": sum(r["relocation_bytes"] for r in aligned),
            "non_relocation_difference_bytes": sum(len(r["non_relocation_difference_offsets"]) for r in aligned)}


def document(config, records):
    return {"work_item": PACKET.name, "task": config["task"], "component": config["component"],
            "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256},
            "crate": config["crate"], "compiler": RUSTC_VERSION,
            "build": dict(cargo=CARGO, rustc_flags=MAIN_FLAGS, profile=PROFILE, locked=LOCKED),
            "boundary": "complete .eh_frame FDE extent at each start address",
            "summary": summary(records), "records": records}


def check_committed(config, target):
    doc = json.loads((PACKET / "records.json").read_text())
    bodies = (PACKET / "bodies.bin").read_bytes()
    if doc["target"]["sha256"] != TARGET_SHA256 or doc["summary"] != summary(doc["records"]):
        raise SystemExit("records.json header or summary is inconsistent")
    if [r["id"] for r in doc["records"]] != [w["id"] for w in config["windows"]]:
        raise SystemExit("records.json does not list the configured windows")
    intervals, controls, bindings = [], 0, {}
    for record in doc["records"]:
        start, end = record["start"], record["end"]
        if target.fde_extent(start) != end - start:
            raise SystemExit(f"{record['id']}: window is not the complete FDE")
        captured = target.read(start, end - start)
        body = bodies[record["source_offset"]:record["source_offset"] + record["built_bytes"]]
        if sha(body) != record["source_body_sha256"] or sha(captured) != record["target_body_sha256"]:
            raise SystemExit(f"{record['id']}: body digest changed")
        intervals.append((start, end))
        if record["relocations"] is None:
            if len(body) == len(captured):
                raise SystemExit(f"{record['id']}: extent-mismatch record has equal extents")
            continue
        result = bp.compare(body, captured, strip(record["relocations"]))
        for key in ("raw_equal_bytes", "relocation_bytes", "raw_equal", "relocation_qualified",
                    "non_relocation_difference_offsets"):
            if result[key] != record[key]:
                raise SystemExit(f"{record['id']}: recorded {key} differs from the recomputed value")
        if not result["relocation_qualified"]:
            continue
        # A masked field is only a relocation if every site of one symbol selects one address.
        expected = resolve([dict(r) for r in record["relocations"]], captured, start)
        for row, again in zip(record["relocations"], expected):
            if row["resolved"] != again["resolved"]:
                raise SystemExit(f"{record['id']}: recorded relocation address differs")
            key = (row["symbol"], row["kind"] in (9, 41, 42))
            if bindings.setdefault(key, row["resolved"]) != row["resolved"]:
                raise SystemExit(f"{record['id']}: {row['symbol']} selects two target addresses")
        # Negative controls: each must stop the window from qualifying.
        masked = {o for r in record["relocations"] for o in range(r["offset"], r["offset"] + 4)}
        free = next(i for i in range(len(body)) if i not in masked)
        flipped = bytearray(body)
        flipped[free] ^= 0x01
        if bp.compare(bytes(flipped), captured, strip(record["relocations"]))["relocation_qualified"]:
            raise SystemExit(f"{record['id']}: corrupted body still qualifies")
        shifted = target.read(start + 1, end - start)
        if bp.compare(body, shifted, strip(record["relocations"]))["relocation_qualified"]:
            raise SystemExit(f"{record['id']}: shifted target window still qualifies")
        controls += 2
        if not result["raw_equal"]:
            if bp.compare(body, captured, [])["relocation_qualified"]:
                raise SystemExit(f"{record['id']}: qualifies without its relocation mask")
            controls += 1
    resolved = {r["resolved"] for rec in doc["records"] for r in rec["relocations"] or []}
    calls = [r for rec in doc["records"] for r in rec["relocations"] or [] if r["kind"] == 4]
    for frag, va in EXPECTED_CALLS.items():
        rows = [r for r in calls if frag in r["symbol"]]
        if not rows or any(r["resolved"] != va for r in rows):
            raise SystemExit("call to " + frag + " does not select " + va)
        controls += 1
    if len(calls) != sum(len([r for r in calls if f in r["symbol"]]) for f in EXPECTED_CALLS):
        raise SystemExit("unexpected direct call field")
    for va, what in EXPECTED_TARGETS.items():
        if va not in resolved:
            raise SystemExit("expected masked call target missing: " + va + " " + what)
        controls += 1
    for va, want in EXPECTED_LOCATIONS.items():
        if va not in resolved or target_location(target, int(va, 16)) != want:
            raise SystemExit("panic location mismatch at " + va)
        controls += 1
    for va, want in EXPECTED_F64.items():
        got, = struct.unpack("<Q", data_at(target, int(va, 16), 8))
        if va not in resolved or got != want:
            raise SystemExit("f64 constant mismatch at " + va)
        controls += 1
    intervals.sort()
    if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
        raise SystemExit("windows overlap")
    return doc, bodies, controls


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()
    config, target = load_config(), Target()
    if args.write or args.rebuild:
        bodies, records = make_records(config, target, build(ROOT / config["crate"]))
        if args.write:
            (PACKET / "bodies.bin").write_bytes(bodies)
            (PACKET / "records.json").write_text(json.dumps(document(config, records), indent=1) + "\n")
    doc, committed, controls = check_committed(config, target)
    def plain(rows):
        # Symbol names carry build-path-dependent hashes; they are descriptive only.
        return [{**r, "relocations": r["relocations"] and
                 [{k: v for k, v in x.items() if k != "symbol"} for x in r["relocations"]]} for r in rows]
    if args.rebuild and (committed != bodies or plain(doc["records"]) != plain(records)):
        raise SystemExit("rebuilt bodies differ from the committed packet")
    if args.report:
        for record in doc["records"]:
            body = committed[record["source_offset"]:record["source_offset"] + record["built_bytes"]]
            captured = target.read(record["start"], record["end"] - record["start"])
            print(f"{record['id']} {record['start_hex']}..{record['end_hex']} status={record['status']} "
                  f"built={record['built_bytes']} target={record['target_fde_bytes']}")
            for row in record["relocations"] or []:
                o = row["offset"]
                print(f"  reloc +{o:#06x} kind={row['kind']:<2} addend={row['addend']:<3} "
                      f"built={body[o:o + 4].hex()} target={captured[o:o + 4].hex()} -> {row['resolved']} {row['symbol']}")
            if record["relocations"] is not None:
                print(f"  bytes={record['bytes']} raw_equal={record['raw_equal_bytes']} "
                      f"relocation_field={record['relocation_bytes']} "
                      f"non_relocation_differences={record['non_relocation_difference_offsets']}")
    s = doc["summary"]
    print(f"{PACKET.name}: {s['relocation_qualified_windows']}/{s['windows']} complete FDEs "
          f"relocation-qualified ({s['raw_equal_windows']} raw-equal), {s['target_bytes']} target bytes, "
          f"{s['raw_equal_bytes']} raw-equal bytes, {s['non_relocation_difference_bytes']} "
          f"non-relocation differences, {s['unmatched_windows']} unmatched, "
          f"{controls} negative controls rejected"
          + (", rebuild identical" if args.rebuild else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
