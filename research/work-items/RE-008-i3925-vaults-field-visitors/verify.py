#!/usr/bin/env python3
"""Rebuild the vaults (Vault, SubAccountTracker) field-identifier visitors and compare them with node #115.

Standard library only. Static: the captured binary is read, never executed.

  verify.py            rebuild, compare, and require the stored records and bodies to be reproduced
  verify.py --write    rebuild, compare, and (re)write windows.json, bodies.bin and comparison.txt
  verify.py --self-test  additionally run the negative controls
  verify.py --scan     list the target instances of every matcher form (including absent ones)

For every planned window the script checks, in this order:
  1. the target interval is exactly one .eh_frame FDE (looked up through .eh_frame_hdr);
  2. the rebuilt function has the same length and, outside its recorded four-byte
     relocation fields, the same bytes (tools/byte_progress.py::compare);
  3. every relocation field is resolved on both sides and the referenced data is equal:
     16-byte compare constants, key strings handed to bcmp, the jump-table block offsets,
     and the name of the dynamic symbol behind the bcmp GOT slot.
Step 3 is what binds the long field names: names of 16 bytes or more are compared
through constant pools whose addresses the relocation mask hides from step 2.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = "research/work-items/RE-008-i3925-vaults-field-visitors"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE_REL = "src/node115-vaults-field-visitors/src/lib.rs"
CRATE_NAME = "node115_vaults_field_visitors"
RUSTC = ["rustc", "+1.95.0"]
FLAGS = ["--edition=2021", "--crate-type=lib", "--crate-name=" + CRATE_NAME, "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "relocation-model=pic", "-C", "lto=off", "--emit=obj"]
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"

# (module, function, record type, key form, decoder error layout, target FDE starts)
PLAN = [
    ("vault", "visit_str_rmp", "Vault", "text key", "MessagePack", [0x28606A0, 0x443E420, 0x4D60C90]),
    ("vault", "visit_str_json", "Vault", "text key", "JSON", [0x2860430, 0x443E690]),
    ("vault", "visit_bytes_rmp", "Vault", "raw-bytes key", "MessagePack", [0x285FDF0, 0x443DDC0, 0x4D60650]),
    ("sub_account_tracker", "local_bytes_rmp", "SubAccountTracker", "raw-bytes key", "MessagePack",
     [0x1828160, 0x2FADFE0, 0x4801510]),
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Elf:
    """Minimal ELF64 little-endian reader for the target image and the rebuilt object."""

    def __init__(self, data: bytes):
        self.data = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        strtab = raw[shstrndx][4]
        self.sections = []
        for name, kind, flags, addr, offset, size, link, info, _align, entsize in raw:
            end = data.index(b"\0", strtab + name)
            self.sections.append({"name": data[strtab + name:end].decode(), "type": kind, "flags": flags,
                                  "addr": addr, "offset": offset, "size": size, "link": link,
                                  "info": info, "entsize": entsize})

    def section(self, name: str) -> dict:
        found = [s for s in self.sections if s["name"] == name]
        if len(found) != 1:
            raise ValueError(f"expected one {name} section")
        return found[0]

    def body(self, section: dict) -> bytes:
        return self.data[section["offset"]:section["offset"] + section["size"]]

    def read(self, address: int, size: int) -> bytes:
        for s in self.sections:
            if s["addr"] and s["type"] != 8 and s["addr"] <= address and address + size <= s["addr"] + s["size"]:
                start = s["offset"] + address - s["addr"]
                return self.data[start:start + size]
        raise ValueError(f"unmapped address 0x{address:x}")

    def name_at(self, table: dict, offset: int) -> str:
        start = table["offset"] + offset
        return self.data[start:self.data.index(b"\0", start)].decode()


class Target(Elf):
    def __init__(self, data: bytes):
        super().__init__(data)
        header = self.section(".eh_frame_hdr")
        blob = self.body(header)
        if blob[:4] != b"\x01\x1b\x03\x3b":
            raise ValueError("unexpected .eh_frame_hdr encodings")
        count = struct.unpack_from("<I", blob, 8)[0]
        self.fde_by_start = {}
        for i in range(count):
            initial, fde = struct.unpack_from("<ii", blob, 12 + 8 * i)
            self.fde_by_start[header["addr"] + initial] = header["addr"] + fde
        dynsym = self.section(".dynsym")
        dynstr = self.sections[dynsym["link"]]
        self.glob_dat = {}
        rela = self.section(".rela.dyn")
        for i in range(rela["size"] // 24):
            offset, info, _addend = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
            if info & 0xFFFFFFFF == 6:  # R_X86_64_GLOB_DAT
                name = struct.unpack_from("<I", data, dynsym["offset"] + 24 * (info >> 32))[0]
                self.glob_dat[offset] = self.name_at(dynstr, name)

        self.relative = {}
        for i in range(rela["size"] // 24):
            offset, info, addend = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
            if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
                self.relative[offset] = addend
        self.fde_starts = sorted(self.fde_by_start)

    def direct_callers(self, starts: set[int]) -> dict[int, list[int]]:
        """FDE starts holding a `call rel32` to one of the given function starts."""
        text = self.section(".text")
        blob = self.body(text)
        found = {s: set() for s in starts}
        at = blob.find(b"\xe8")
        while at != -1 and at + 5 <= len(blob):
            callee = text["addr"] + at + 5 + struct.unpack_from("<i", blob, at + 1)[0]
            if callee in found:
                index = bisect.bisect_right(self.fde_starts, text["addr"] + at) - 1
                owner = self.fde_starts[index]
                if owner != callee and text["addr"] + at < self.fde_extent(owner)[1]:
                    found[callee].add(owner)
            at = blob.find(b"\xe8", at + 1)
        return {s: sorted(v) for s, v in found.items()}

    def struct_names(self, start: int) -> list[str]:
        """Serde `struct <Name> with <n> elements` strings that the FDE at `start` loads the
        address of through a relocated (pointer, length) pair in .data.rel.ro."""
        begin, end = self.fde_extent(start)
        code = self.read(begin, end - begin)
        ro, rel_ro = self.section(".rodata"), self.section(".data.rel.ro")
        names = set()
        for at in range(len(code) - 6):
            if code[at] in (0x48, 0x4C) and code[at + 1] == 0x8D and code[at + 2] & 0xC7 == 0x05:
                address = begin + at + 7 + struct.unpack_from("<i", code, at + 3)[0]
                if not rel_ro["addr"] <= address < rel_ro["addr"] + rel_ro["size"] - 16:
                    continue
                pointer = self.relative.get(address)
                if pointer is None or not ro["addr"] <= pointer < ro["addr"] + ro["size"]:
                    continue
                length = struct.unpack_from("<Q", self.read(address + 8, 8))[0]
                if 8 < length < 96:
                    text = self.read(pointer, length)
                    if text.startswith(b"struct ") and text.endswith((b" elements", b" element")):
                        names.add(text.decode("ascii"))
        return sorted(names)

    def fde_extent(self, start: int) -> tuple[int, int]:
        """(start, end) of the FDE that .eh_frame_hdr lists for this exact start address."""
        fde = self.fde_by_start.get(start)
        if fde is None:
            raise ValueError(f"0x{start:x} is not an FDE start")
        length, cie_delta = struct.unpack_from("<Ii", self.read(fde, 8))
        if length in (0, 0xFFFFFFFF) or cie_delta == 0:
            raise ValueError("unsupported FDE header")
        pc_begin, pc_range = struct.unpack_from("<iI", self.read(fde + 8, 8))
        begin = fde + 8 + pc_begin  # DW_EH_PE_pcrel | DW_EH_PE_sdata4, as the hdr table uses
        if begin != start:
            raise ValueError("FDE pc_begin differs from its .eh_frame_hdr entry")
        return begin, begin + pc_range

    def fde_starts_of_size(self, size: int) -> list[int]:
        """Every .eh_frame_hdr FDE start whose FDE covers exactly size bytes."""
        if not hasattr(self, "_extents"):
            self._extents = {}
            for begin in sorted(self.fde_by_start):
                try:
                    self._extents[begin] = self.fde_extent(begin)
                except ValueError:
                    continue
        return [b for b, (_s, e) in self._extents.items() if e - b == size]


class Object(Elf):
    def __init__(self, data: bytes):
        super().__init__(data)
        symtab = [s for s in self.sections if s["type"] == 2][0]
        strtab = self.sections[symtab["link"]]
        self.symbols = []
        for i in range(symtab["size"] // 24):
            name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", data, symtab["offset"] + 24 * i)
            self.symbols.append({"name": self.name_at(strtab, name) if name else "", "type": info & 15,
                                 "shndx": shndx, "value": value, "size": size})
        self.relocations = {}
        for s in self.sections:
            if s["type"] == 4:
                rows = []
                for i in range(s["size"] // 24):
                    offset, info, addend = struct.unpack_from("<QQq", data, s["offset"] + 24 * i)
                    rows.append({"offset": offset, "kind": info & 0xFFFFFFFF, "symbol": info >> 32, "addend": addend})
                self.relocations.setdefault(s["info"], []).extend(rows)

    def function(self, module: str, name: str) -> dict:
        needle = f"{len(module)}{module}{len(name)}{name}17h"
        found = [s for s in self.symbols if s["type"] == 2 and needle in s["name"]]
        if len(found) != 1:
            raise ValueError(f"expected one symbol for {module}::{name}, found {len(found)}")
        symbol = found[0]
        section = self.sections[symbol["shndx"]]
        start = section["offset"] + symbol["value"]
        rows = [r for r in self.relocations.get(symbol["shndx"], [])
                if symbol["value"] <= r["offset"] < symbol["value"] + symbol["size"]]
        return {"symbol": symbol, "shndx": symbol["shndx"], "value": symbol["value"],
                "body": self.data[start:start + symbol["size"]],
                "relocations": sorted(rows, key=lambda r: r["offset"])}


def build(source: Path) -> tuple[Object, str]:
    version = subprocess.check_output(RUSTC + ["--version"], text=True).strip()
    if version != RUSTC_VERSION:
        raise ValueError(f"unexpected compiler: {version}")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "visitors.o"
        subprocess.check_call(RUSTC + FLAGS + ["-o", str(out), str(source)])
        return Object(out.read_bytes()), version


def data_checks(obj: Object, fn: dict, target: Target, start: int, captured: bytes) -> list[dict]:
    """Resolve each relocation field on both sides and compare what it refers to."""
    checks = []
    table_starts = set()
    resolved = []
    for row in fn["relocations"]:
        at = row["offset"] - fn["value"]
        symbol = obj.symbols[row["symbol"]]
        displacement = struct.unpack_from("<i", captured, at)[0]
        referenced = start + at + 4 + displacement  # all recorded fields end their instruction
        if row["addend"] != -4 and not (row["kind"] == 2 and symbol["shndx"]):
            raise ValueError("relocation field does not end its instruction")
        resolved.append((row, at, symbol, referenced))
        if row["kind"] == 2 and symbol["shndx"]:
            section = obj.sections[symbol["shndx"]]
            if obj.relocations.get(symbol["shndx"]):
                table_starts.add(symbol["value"] + row["addend"] + 4)
    for row, at, symbol, referenced in resolved:
        if row["kind"] in (9, 41, 42) and not symbol["shndx"]:
            slot = target.glob_dat.get(referenced)
            checks.append({"offset": at, "what": "GOT slot symbol", "source": symbol["name"],
                           "target_address": referenced, "target": slot, "equal": slot == symbol["name"]})
            continue
        if row["kind"] != 2 or not symbol["shndx"]:
            raise ValueError(f"unexpected relocation kind {row['kind']} against {symbol['name']}")
        section = obj.sections[symbol["shndx"]]
        begin = symbol["value"] + row["addend"] + 4
        blob = obj.body(section)
        if section["name"].startswith(".rodata.cst"):
            width = int(section["name"][len(".rodata.cst"):])
            if begin % width or begin + width > len(blob):
                raise ValueError("constant-pool reference is not entry aligned")
            source, got = blob[begin:begin + width], target.read(referenced, width)
            checks.append({"offset": at, "what": f"{width}-byte compare constant", "source": source.hex(),
                           "target_address": referenced, "target": got.hex(), "equal": source == got})
        elif obj.relocations.get(symbol["shndx"]):
            entries = {r["offset"]: r for r in obj.relocations[symbol["shndx"]]}
            source_blocks, target_blocks, k = [], [], 0
            while True:
                entry = entries.get(begin + 4 * k)
                if entry is None or obj.symbols[entry["symbol"]]["shndx"] != fn["shndx"]:
                    break
                if k and begin + 4 * k in table_starts:
                    break
                source_blocks.append(obj.symbols[entry["symbol"]]["value"] + entry["addend"] - 4 * k - fn["value"])
                value = struct.unpack_from("<i", target.read(referenced + 4 * k, 4))[0]
                target_blocks.append(referenced + value - start)
                k += 1
            if not source_blocks:
                raise ValueError("empty jump table")
            checks.append({"offset": at, "what": f"jump table of {k} block offsets", "source": source_blocks,
                           "target_address": referenced, "target": target_blocks,
                           "equal": source_blocks == target_blocks})
        else:
            source = blob[begin:]
            got = target.read(referenced, len(source))
            checks.append({"offset": at, "what": f"{len(source)}-byte key string", "source": source.decode("ascii"),
                           "target_address": referenced, "target": got.decode("latin-1"), "equal": source == got})
    return checks


def run(write: bool, self_test: bool) -> int:
    target_bytes = (ROOT / TARGET_REL).read_bytes()
    if sha256(target_bytes) != TARGET_SHA256:
        raise ValueError("target digest differs")
    target = Target(target_bytes)
    source_path = ROOT / SOURCE_REL
    obj, version = build(source_path)
    bodies, offsets, records, log = bytearray(), {}, [], []
    callers = target.direct_callers({start for row in PLAN for start in row[5]})
    for module, name, record_type, key_form, layout, starts in PLAN:
        fn = obj.function(module, name)
        body = fn["body"]
        if (module, name) not in offsets:
            offsets[(module, name)] = len(bodies)
            bodies += body
        rows = [{"offset": r["offset"] - fn["value"], "kind": r["kind"], "width": 4, "addend": r["addend"]}
                for r in fn["relocations"]]
        for start in starts:
            begin, end = target.fde_extent(start)
            captured = target.read(begin, end - begin)
            if len(captured) != len(body):
                raise ValueError(f"{module}::{name} is {len(body)} bytes, FDE 0x{start:x} is {len(captured)}")
            result = byte_progress.compare(body, captured, rows)
            checks = data_checks(obj, fn, target, begin, captured)
            ok = result["relocation_qualified"] and all(c["equal"] for c in checks)
            log.append(f"0x{begin:x}..0x{end:x} {module}::{name} bytes={result['bytes']} raw_equal={result['raw_equal_bytes']} "
                       f"relocation_bytes={result['relocation_bytes']} non_relocation_differences="
                       f"{len(result['non_relocation_difference_offsets'])} data_references={len(checks)} "
                       f"data_equal={sum(c['equal'] for c in checks)} {'MATCH' if ok else 'MISMATCH'}")
            for c in checks:
                log.append(f"    +0x{c['offset']:x} -> 0x{c['target_address']:x} {c['what']}: "
                           f"{'equal' if c['equal'] else 'DIFFERENT'} source={c['source']!r} target={c['target']!r}")
            if not ok:
                print("\n".join(log[-(len(checks) + 1):]))
                raise ValueError(f"mismatch at 0x{start:x}")
            records.append({
                "id": f"node115-vaults-fv-{module.replace('_', '-')}-{name.replace('_', '-')}-{begin:x}",
                "label": f"vaults {record_type} field visitor, {key_form}, {layout} error layout (0x{begin:x})",
                "component": "vaults", "record_type": record_type, "source_function": f"{module}::{name}",
                "start": begin, "end": end, "bytes": end - begin,
                "target_body_sha256": sha256(captured),
                "source_offset": offsets[(module, name)], "source_body_sha256": sha256(body),
                "raw_equal": result["raw_equal"], "raw_equal_bytes": result["raw_equal_bytes"],
                "relocation_bytes": result["relocation_bytes"],
                "non_relocation_difference_offsets": result["non_relocation_difference_offsets"],
                "relocation_qualified": result["relocation_qualified"],
                "relocations": rows, "data_references": checks,
                "direct_callers": [{"start": caller, "struct_names": target.struct_names(caller)}
                                   for caller in callers[begin]],
            })
            for caller in records[-1]["direct_callers"]:
                log.append(f"    called from FDE 0x{caller['start']:x} naming {caller['struct_names']}")
    starts_sorted = sorted((r["start"], r["end"]) for r in records)
    if any(a[1] > b[0] for a, b in zip(starts_sorted, starts_sorted[1:])):
        raise ValueError("planned windows overlap")
    totals = {"windows": len(records), "bytes": sum(r["bytes"] for r in records),
              "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
              "raw_equal_windows": sum(r["raw_equal"] for r in records),
              "relocation_qualified_windows": sum(r["relocation_qualified"] for r in records),
              "data_references": sum(len(r["data_references"]) for r in records),
              "data_references_equal": sum(c["equal"] for r in records for c in r["data_references"]),
              "windows_with_named_direct_caller": sum(
                  any(c["struct_names"] for c in r["direct_callers"]) for r in records),
              "unique_source_functions": len(offsets), "record_types": len({r["record_type"] for r in records})}
    document = {"schema_version": 1, "task": "RE-008", "component": "vaults",
                "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
                "source": {"path": SOURCE_REL, "sha256": sha256(source_path.read_bytes())},
                "toolchain": {"rustc": version, "flags": FLAGS},
                "bodies": {"path": "bodies.bin", "bytes": len(bodies), "sha256": sha256(bytes(bodies))},
                "totals": totals, "records": records}
    text = json.dumps(document, indent=1) + "\n"
    summary = (f"{totals['relocation_qualified_windows']}/{totals['windows']} relocation-qualified, "
               f"{totals['bytes']} B, {totals['raw_equal_bytes']} raw-equal bytes, "
               f"{totals['data_references_equal']}/{totals['data_references']} data references equal")
    log.append("TOTAL " + summary)
    if write:
        (HERE / "bodies.bin").write_bytes(bytes(bodies))
        (HERE / "windows.json").write_text(text)
        (HERE / "comparison.txt").write_text("\n".join(log) + "\n")
    else:
        if (HERE / "bodies.bin").read_bytes() != bytes(bodies):
            raise ValueError("rebuilt bodies differ from bodies.bin")
        if (HERE / "windows.json").read_text() != text:
            raise ValueError("rebuilt records differ from windows.json")
        if (HERE / "comparison.txt").read_text() != "\n".join(log) + "\n":
            raise ValueError("comparison log differs from comparison.txt")
    print("PASS: " + summary)
    if self_test:
        controls(obj, target)
    return 0


def controls(obj: Object, target: Target) -> None:
    """Negative controls: each must be rejected."""
    rejected = 0
    fn = obj.function("vault", "visit_str_rmp")
    start, end = target.fde_extent(0x28606A0)
    captured = target.read(start, end - start)
    rows = [{"offset": r["offset"] - fn["value"], "kind": r["kind"], "width": 4, "addend": r["addend"]}
            for r in fn["relocations"]]
    masked = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
    # 1. one non-relocation byte changed
    free = next(i for i in range(len(captured)) if i not in masked)
    mutated = bytearray(fn["body"]); mutated[free] ^= 1
    rejected += not byte_progress.compare(bytes(mutated), captured, rows)["relocation_qualified"]
    # 2. a different extent
    try:
        byte_progress.compare(fn["body"][:-1], captured, rows)
    except ValueError:
        rejected += 1
    # 3. the same matcher with the other error layout (Ok tag 0 instead of 9)
    other = obj.function("vault", "visit_str_json")
    other_rows = [{"offset": r["offset"] - other["value"], "kind": r["kind"], "width": 4, "addend": r["addend"]}
                  for r in other["relocations"]]
    rejected += not byte_progress.compare(other["body"], captured, other_rows)["relocation_qualified"]
    # 4. uniqueness: every other .text FDE of a planned function's length is rejected
    planned = {s for row in PLAN for s in row[5]}
    others = accepted = 0
    for module, name, *_rest in PLAN:
        f = obj.function(module, name)
        f_rows = [{"offset": r["offset"] - f["value"], "kind": r["kind"], "width": 4, "addend": r["addend"]}
                  for r in f["relocations"]]
        for s in target.fde_starts_of_size(len(f["body"])):
            if s in planned:
                continue
            others += 1
            accepted += byte_progress.compare(f["body"], target.read(s, len(f["body"])), f_rows)["relocation_qualified"]
    print(f"uniqueness: {others} other same-length FDEs, {accepted} accepted")
    rejected += others > 0 and accepted == 0
    # 5. a changed compare constant behind an unchanged relocation field
    checks = data_checks(obj, fn, target, start, captured)
    constant = next(c for c in checks if "compare constant" in c["what"])
    address = constant["target_address"]
    section = next(s for s in target.sections if s["addr"] and s["type"] != 8
                   and s["addr"] <= address < s["addr"] + s["size"])
    tampered = bytearray(target.data); tampered[section["offset"] + address - section["addr"]] ^= 0x20
    changed = data_checks(obj, fn, Target(bytes(tampered)), start, captured)
    rejected += not all(c["equal"] for c in changed)
    # 6. an address that is not an FDE start
    try:
        target.fde_extent(0x28606A1)
    except ValueError:
        rejected += 1
    print(f"{rejected}/6 negative controls rejected")
    if rejected != 6:
        raise ValueError("a negative control was accepted")


def scan(modules=("vault", "sub_account_tracker")) -> int:
    """For every vault matcher form, list the same-length .text FDEs it relocation-qualifies against."""
    target = Target((ROOT / TARGET_REL).read_bytes())
    obj, _version = build(ROOT / SOURCE_REL)
    for name in ("visit_str_rmp", "visit_str_json", "local_str_rmp", "local_str_json", "visit_bytes_rmp",
                 "visit_bytes_json", "local_bytes_rmp", "key_from_str_rmp", "key_from_str_json",
                 "key_from_bytes_rmp"):
      for module in modules:
        fn = obj.function(module, name)
        rows = [{"offset": r["offset"] - fn["value"], "kind": r["kind"], "width": 4, "addend": r["addend"]}
                for r in fn["relocations"]]
        candidates = target.fde_starts_of_size(len(fn["body"]))
        hits = []
        for start in candidates:
            captured = target.read(start, len(fn["body"]))
            if byte_progress.compare(fn["body"], captured, rows)["relocation_qualified"]:
                checks = data_checks(obj, fn, target, start, captured)
                hits.append(f"0x{start:x}({sum(c['equal'] for c in checks)}/{len(checks)})")
        print(f"scan {module}::{name} {len(fn['body'])} B: {len(candidates)} same-length FDEs, "
              f"{len(hits)} relocation-qualified {' '.join(hits)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--scan", action="store_true", help="list target instances of every matcher form")
    args = parser.parse_args()
    if args.scan:
        return scan()
    return run(args.write, args.self_test)


if __name__ == "__main__":
    sys.exit(main())
