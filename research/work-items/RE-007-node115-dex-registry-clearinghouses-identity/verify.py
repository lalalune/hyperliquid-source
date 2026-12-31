#!/usr/bin/env python3
"""Byte-compare independently authored Rust with node #115 `.text` FDEs.

Default mode is offline: it authenticates the target, re-derives every FDE extent from
`.eh_frame_hdr`/`.eh_frame`, recompares the recorded rebuilt bodies (`bodies.bin`) with the
captured bytes under the recorded four-byte relocation masks, and runs negative controls.
`--rebuild` rebuilds the harness with the pinned toolchain (offline cargo, ThinLTO, jemalloc)
and requires the fresh bodies and relocations to equal the recorded ones. `--write`
regenerates `records.json`, `bodies.bin` and `validation.txt` from a fresh rebuild.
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
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
CONFIG = json.loads((PACKET / "packet.json").read_text(encoding="utf-8"))
TARGET_PATH = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
TOOLCHAIN = "1.95.0"
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def elf_sections(data: bytes) -> list[dict]:
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    entsize, count, names = struct.unpack_from("<HHH", data, 0x3A)
    rows = []
    for index in range(count):
        name, typ, flags, addr, off, size, link, info = struct.unpack_from("<IIQQQQII", data, shoff + index * entsize)
        rows.append({"name_offset": name, "type": typ, "flags": flags, "address": addr, "offset": off,
                     "size": size, "link": link, "info": info})
    table = rows[names]
    for row in rows:
        start = table["offset"] + row.pop("name_offset")
        row["name"] = data[start:data.index(b"\0", start)].decode("latin1")
    return rows


class Target:
    """Authenticated node #115 image with exact FDE extents."""

    def __init__(self, data: bytes | None = None):
        self.data = (ROOT / TARGET_PATH).read_bytes() if data is None else data
        if len(self.data) != TARGET_SIZE or sha256(self.data) != TARGET_SHA256:
            raise AssertionError("target is not node #115")
        self.sections = {s["name"]: s for s in elf_sections(self.data)}
        self.text = self.sections[".text"]
        header, frame = self.sections[".eh_frame_hdr"], self.sections[".eh_frame"]
        off = header["offset"]
        if self.data[off:off + 4] != bytes([1, 0x1B, 0x03, 0x3B]):
            raise AssertionError("unsupported .eh_frame_hdr encoding")
        count = struct.unpack_from("<I", self.data, off + 8)[0]
        self.fde_of = {}
        for i in range(count):
            start, fde = struct.unpack_from("<ii", self.data, off + 12 + 8 * i)
            self.fde_of[header["address"] + start] = header["address"] + fde
        self.frame = frame

    def fde_extent(self, start: int) -> tuple[int, int]:
        """(start, end) of the FDE whose search-table key is `start`."""
        fde = self.fde_of.get(start)
        if fde is None:
            raise AssertionError(f"no FDE starts at {start:#x}")
        off = self.frame["offset"] + fde - self.frame["address"]
        length, cie_delta = struct.unpack_from("<II", self.data, off)
        if length in (0, 0xFFFFFFFF) or cie_delta == 0:
            raise AssertionError("unsupported FDE header")
        begin, size = struct.unpack_from("<iI", self.data, off + 8)
        if fde + 8 + begin != start:
            raise AssertionError("FDE pc_begin differs from its search-table key")
        return start, start + size

    def got_slots(self, slots: set[int]) -> dict[int, str]:
        """Link-time content of the requested GOT slots, from .rela.dyn."""
        dyn, found = self.sections[".rela.dyn"], {}
        dynsym, dynstr = self.sections[".dynsym"], self.sections[".dynstr"]
        raw = self.data[dyn["offset"]:dyn["offset"] + dyn["size"]]
        for offset, info, addend in struct.iter_unpack("<QQq", raw):
            if offset in slots:
                if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
                    found[offset] = f"{addend:#x}"
                else:
                    name = struct.unpack_from("<I", self.data, dynsym["offset"] + 24 * (info >> 32))[0]
                    begin = dynstr["offset"] + name
                    found[offset] = "dynamic:" + self.data[begin:self.data.index(b"\0", begin)].decode("latin1")
        return found

    def resolve(self, start: int, rows: list[dict]) -> list[str]:
        """Destination each relocation field of the captured window at `start` refers to."""
        fields, slots = [], set()
        for row in rows:
            place = start + row["offset"]
            value = struct.unpack("<i", self.body(place, place + 4))[0] + place - row["addend"]
            fields.append((row["type"], value))
            if row["type"] in (9, 41, 42):
                slots.add(value)
        content = self.got_slots(slots) if slots else {}
        return [f"got:{content.get(value, 'unresolved')}" if kind in (9, 41, 42) else f"{value:#x}"
                for kind, value in fields]

    def body(self, start: int, end: int) -> bytes:
        text = self.text
        if not (text["address"] <= start < end <= text["address"] + text["size"]):
            raise AssertionError("window outside .text")
        off = text["offset"] + start - text["address"]
        return self.data[off:off + end - start]


def object_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    """STT_FUNC bodies of one relocatable object with their RELA rows (function-relative)."""
    secs = elf_sections(obj)
    symtab = next(s for s in secs if s["type"] == 2)
    strtab = secs[symtab["link"]]
    names = obj[strtab["offset"]:strtab["offset"] + strtab["size"]]
    relas: dict[int, list[tuple[int, int, int]]] = {}
    for sec in secs:
        if sec["type"] == 4:
            relas[sec["info"]] = [struct.unpack_from("<QQq", obj, p)
                                  for p in range(sec["offset"], sec["offset"] + sec["size"], 24)]
    def symbol_name(index: int) -> str:
        name, info, _other, shndx, _value, _size = struct.unpack_from("<IBBHQQ", obj, symtab["offset"] + 24 * index)
        if info & 0xF == 3 and shndx < len(secs):  # STT_SECTION: the addend selects the object
            return "section:" + secs[shndx]["name"]
        return names[name:names.index(b"\0", name)].decode("latin1")

    out = {}
    for p in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, p)
        if info & 0xF != 2 or size == 0 or shndx == 0 or shndx >= len(secs):
            continue
        sec = secs[shndx]
        symbol = names[name:names.index(b"\0", name)].decode("latin1")
        body = obj[sec["offset"] + value:sec["offset"] + value + size]
        rows = [{"offset": off - value, "width": 4, "type": rinfo & 0xFFFFFFFF, "addend": addend,
                 "symbol": symbol_name(rinfo >> 32)}
                for off, rinfo, addend in relas.get(shndx, []) if value <= off < value + size]
        out[symbol] = (body, sorted(rows, key=lambda r: r["offset"]))
    return out


def target_dir() -> Path:
    return Path(os.environ.get("IDENTITY_TARGET_DIR", ROOT / "work" / "identity-target" / CONFIG["component"]))


def rebuild() -> dict[str, tuple[bytes, list[dict]]]:
    """Offline release build of the harness; returns post-ThinLTO function bodies."""
    version = subprocess.check_output(["rustc", f"+{TOOLCHAIN}", "--version"], text=True).strip()
    if version != RUSTC_VERSION:
        raise AssertionError(f"unexpected toolchain: {version}")
    harness, tdir = ROOT / CONFIG["harness"], target_dir()
    deps = tdir / "release" / "deps"
    stem = CONFIG["app_crate"]
    if deps.is_dir():
        for old in deps.glob(stem + "-*"):
            if old.is_file():
                old.unlink()
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), CARGO_NET_OFFLINE="true",
               RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "2"))
    subprocess.run(["cargo", f"+{TOOLCHAIN}", "build", "--release", "--offline", "--locked",
                    "--manifest-path", str(harness / "Cargo.toml")], env=env, check=True)
    functions: dict[str, tuple[bytes, list[dict]]] = {}
    ambiguous: set[str] = set()
    for path in sorted(deps.glob(stem + "-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for symbol, value in object_functions(raw).items():
            if symbol in functions and functions[symbol] != value:
                ambiguous.add(symbol)  # e.g. a sysroot function with per-module local copies
            functions[symbol] = value
    for junk in deps.glob(stem + "-*.bc"):
        junk.unlink()
    for symbol in ambiguous:
        del functions[symbol]
    return functions


def pick(functions: dict, needle: str) -> tuple[str, bytes, list[dict]]:
    found = [name for name in functions if needle in name]
    if len(found) != 1:
        raise AssertionError(f"symbol {needle!r} resolves to {found}")
    return (found[0], *functions[found[0]])


def build_records(target: Target, functions: dict) -> tuple[dict, bytes, list[str]]:
    bodies, records, unmatched, log = b"", [], [], []
    for window in CONFIG["windows"]:
        start = int(window["start"], 16)
        _, end = target.fde_extent(start)
        captured = target.body(start, end)
        symbol, body, relocations = pick(functions, window["symbol"])
        row = {"start": start, "end": end, "start_hex": f"{start:#x}", "end_hex": f"{end:#x}",
               "bytes": end - start, "label": window["label"], "harness_symbol": symbol,
               "target_body_sha256": sha256(captured)}
        if len(body) != len(captured):
            unmatched.append({**row, "status": "unmatched-extent", "rebuilt_bytes": len(body),
                              "rebuilt_body_sha256": sha256(body)})
            log.append(f"{start:#x}..{end:#x} {window['symbol']}: UNMATCHED extent rebuilt={len(body)} target={len(captured)}")
            continue
        result = byte_progress.compare(body, captured, relocations)
        if not result["relocation_qualified"]:
            unmatched.append({**row, "status": "unmatched-bytes", "rebuilt_bytes": len(body),
                              "rebuilt_body_sha256": sha256(body),
                              "non_relocation_difference_offsets": result["non_relocation_difference_offsets"]})
            log.append(f"{start:#x}..{end:#x} {window['symbol']}: UNMATCHED "
                       f"{len(result['non_relocation_difference_offsets'])} non-relocation byte differences")
            continue
        for relocation, destination in zip(relocations, target.resolve(start, relocations)):
            relocation["target"] = destination
        records.append({**row, "id": window["id"], "source_offset": len(bodies), "source_body_sha256": sha256(body),
                        "raw_equal_bytes": result["raw_equal_bytes"], "relocation_bytes": result["relocation_bytes"],
                        "raw_equal": result["raw_equal"], "relocations": relocations})
        bodies += body
        log.append(f"{start:#x}..{end:#x} {window['symbol']}: relocation-qualified, {end - start} B, "
                   f"{result['raw_equal_bytes']} raw-equal, {len(relocations)} relocation fields, "
                   f"0 non-relocation differences")
    doc = {"work_item": CONFIG["work_item"], "component": CONFIG["component"],
           "relocation_targets": relocation_targets(records),
           "target": {"path": TARGET_PATH, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
           "toolchain": {"rustc": RUSTC_VERSION, "profile": "release: opt-level=3, lto=thin, overflow-checks=true",
                         "allocator": "tikv-jemallocator 0.6.0 (global allocator)", "harness": CONFIG["harness"],
                         "post_link_objects": "RUSTFLAGS=-C save-temps; post-ThinLTO per-module objects"},
           "comparison": "tools/byte_progress.py::compare; masks are exactly the recorded four-byte relocation fields; no relaxations",
           "records": records, "unmatched": unmatched,
           "summary": {"windows": len(records), "bytes": sum(r["bytes"] for r in records),
                       "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
                       "relocation_bytes": sum(r["relocation_bytes"] for r in records),
                       "raw_equal_windows": sum(r["raw_equal"] for r in records),
                       "unmatched_windows": len(unmatched)}}
    return doc, bodies, log


def relocation_targets(records: list[dict]) -> dict[str, str]:
    """Harness symbol -> node #115 destination; one symbol must never name two destinations."""
    table: dict[str, str] = {}
    for row in records:
        for relocation in row["relocations"]:
            symbol = relocation["symbol"]
            if symbol.startswith("section:") or ".L" in symbol or not symbol:
                continue  # anonymous data: the addend, not the symbol, selects the object
            key = symbol if relocation["type"] in (2, 4) else "got:" + symbol
            destination = relocation["target"]
            if table.setdefault(key, destination) != destination:
                raise AssertionError(f"{symbol} resolves to both {table[key]} and {destination}")
    return dict(sorted(table.items()))


def verify_records(doc: dict, bodies: bytes, target: Target) -> dict:
    if doc["target"] != {"path": TARGET_PATH, "sha256": TARGET_SHA256, "size": TARGET_SIZE}:
        raise AssertionError("records name another target")
    if doc["component"] != CONFIG["component"] or doc["work_item"] != CONFIG["work_item"]:
        raise AssertionError("records belong to another packet")
    seen, cursor, totals = [], 0, {"windows": 0, "bytes": 0, "raw_equal_bytes": 0, "relocation_bytes": 0, "raw_equal_windows": 0}
    for row in doc["records"]:
        start, end = row["start"], row["end"]
        if target.fde_extent(start) != (start, end) or row["bytes"] != end - start:
            raise AssertionError(f"window {start:#x} is not one complete FDE")
        if any(start < e and s < end for s, e in seen):
            raise AssertionError("overlapping windows")
        seen.append((start, end))
        captured = target.body(start, end)
        if sha256(captured) != row["target_body_sha256"]:
            raise AssertionError("target body digest differs")
        if row["source_offset"] != cursor:
            raise AssertionError("bodies.bin is not the concatenation of the recorded bodies")
        body = bodies[cursor:cursor + end - start]
        cursor += end - start
        if len(body) != end - start or sha256(body) != row["source_body_sha256"]:
            raise AssertionError("rebuilt body digest differs")
        result = byte_progress.compare(body, captured, row["relocations"])
        if not result["relocation_qualified"]:
            raise AssertionError(f"non-relocation difference in {start:#x}")
        for key in ("raw_equal_bytes", "relocation_bytes", "raw_equal"):
            if row[key] != result[key]:
                raise AssertionError(f"recorded {key} differs for {start:#x}")
        if [r["target"] for r in row["relocations"]] != target.resolve(start, row["relocations"]):
            raise AssertionError(f"recorded relocation destinations differ for {start:#x}")
        totals["windows"] += 1
        totals["bytes"] += end - start
        totals["raw_equal_bytes"] += result["raw_equal_bytes"]
        totals["relocation_bytes"] += result["relocation_bytes"]
        totals["raw_equal_windows"] += result["raw_equal"]
    if cursor != len(bodies):
        raise AssertionError("trailing bytes in bodies.bin")
    if relocation_targets(doc["records"]) != doc["relocation_targets"]:
        raise AssertionError("relocation destination table differs")
    for key, value in totals.items():
        if doc["summary"][key] != value:
            raise AssertionError(f"summary {key} differs")
    if doc["summary"]["unmatched_windows"] != len(doc["unmatched"]):
        raise AssertionError("summary unmatched count differs")
    for row in doc["unmatched"]:
        if target.fde_extent(row["start"]) != (row["start"], row["end"]):
            raise AssertionError("unmatched row is not one complete FDE")
        if sha256(target.body(row["start"], row["end"])) != row["target_body_sha256"]:
            raise AssertionError("unmatched target digest differs")
        if any(row["start"] < e and s < row["end"] for s, e in seen):
            raise AssertionError("unmatched row overlaps a matched window")
    return totals


def negative_controls(doc: dict, bodies: bytes, target: Target) -> int:
    """Each corruption must be rejected."""
    def flip_body(d, b):
        row = d["records"][0]
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        at = next(i for i in range(row["bytes"]) if i not in masked)
        mutated = bytearray(b)
        mutated[row["source_offset"] + at] ^= 0x01
        body = bytes(mutated[row["source_offset"]:row["source_offset"] + row["bytes"]])
        row["source_body_sha256"] = sha256(body)  # keep the digest consistent: the comparison itself must fail
        return d, bytes(mutated)

    def widen_mask(d, b):
        row = d["records"][0]
        row["relocations"] = row["relocations"] + [{"offset": 0, "width": row["bytes"], "type": 2, "addend": 0}]
        return d, b

    def shift_window(d, b):
        d["records"][0]["start"] += 1
        return d, b

    def short_window(d, b):
        d["records"][0]["end"] -= 1
        d["records"][0]["bytes"] -= 1
        return d, b

    def other_target(d, b):
        d["target"]["sha256"] = "0" * 64
        return d, b

    def duplicate(d, b):
        d["records"].append(copy.deepcopy(d["records"][0]))
        return d, b

    def inflate(d, b):
        d["records"][0]["raw_equal_bytes"] += 1
        return d, b

    rejected = 0
    for mutate in (flip_body, widen_mask, shift_window, short_window, other_target, duplicate, inflate):
        bad_doc, bad_bodies = mutate(copy.deepcopy(doc), bodies)
        try:
            verify_records(bad_doc, bad_bodies, target)
        except (AssertionError, ValueError, KeyError, StopIteration):
            rejected += 1
        else:
            raise AssertionError(f"negative control {mutate.__name__} was accepted")
    return rejected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rebuild and regenerate records.json/bodies.bin/validation.txt")
    parser.add_argument("--rebuild", action="store_true", help="rebuild and require the recorded bodies/relocations")
    args = parser.parse_args()
    target = Target()
    if args.write:
        doc, bodies, log = build_records(target, rebuild())
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        (PACKET / "bodies.bin").write_bytes(bodies)
        totals = verify_records(doc, bodies, target)
        rejected = negative_controls(doc, bodies, target)
        log.append(f"TOTAL {totals['windows']} relocation-qualified windows, {totals['bytes']} B, "
                   f"{totals['raw_equal_bytes']} raw-equal B, {totals['relocation_bytes']} relocation B, "
                   f"{totals['raw_equal_windows']} raw-equal windows, {len(doc['unmatched'])} unmatched; "
                   f"{rejected}/7 negative controls rejected")
        (PACKET / "validation.txt").write_text("\n".join(log) + "\n", encoding="utf-8")
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_221_0104)
    bodies = (PACKET / "bodies.bin").read_bytes()
    totals = verify_records(doc, bodies, target)
    rejected = negative_controls(doc, bodies, target)
    if args.rebuild:
        fresh_doc, fresh_bodies, _ = build_records(target, rebuild())
        if fresh_bodies != bodies or fresh_doc != doc:
            raise AssertionError("fresh rebuild differs from the recorded bodies or relocations")
    print(f"PASS {CONFIG['work_item']}: {totals['windows']} relocation-qualified FDE windows, {totals['bytes']} B, "
          f"{totals['raw_equal_bytes']} raw-equal B, {totals['raw_equal_windows']} raw-equal windows, "
          f"{len(doc['unmatched'])} unmatched recorded; {rejected}/7 negative controls rejected"
          + ("; fresh rebuild identical" if args.rebuild else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
