#!/usr/bin/env python3
"""Rebuild and compare two argument formatters of the node 115 action-wire error Display
and the two library formatters they reference. The captured binary is only read."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FMT = "{}"
# key, start, end (exclusive), object symbol substring, component, dependency, label
WINDOWS = (
    ("S", 0x4228d60, 0x4228d96, "display_thunks..S$u20$as$u20$core..fmt..Display", "action-wire", None,
     "action-wire error Display argument formatter, write!(f, %r, *self.0) for a reference to String (0x4228d60)" % FMT),
    ("U", 0x4228de0, 0x4228e16, "display_thunks..U$u20$as$u20$core..fmt..Display", "action-wire", None,
     "action-wire error Display argument formatter, write!(f, %r, *self.0) for a reference to NonZeroU32 (0x4228de0)" % FMT),
    ("string", 0x41d5360, 0x41d5374, "alloc6stringNtB5_6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt", "foundation",
     "rust-alloc", "alloc (rustc 1.95.0 sysroot) <String as core::fmt::Display>::fmt (0x41d5360)"),
    ("nonzero", 0x4304280, 0x4304376, "core..num..nonzero..NonZero$LT$T$GT$$u20$as$u20$core..fmt..Display", "foundation",
     "rust-core", "core (rustc 1.95.0 sysroot) <NonZero<u32> as core::fmt::Display>::fmt, local instance (0x4304280)"),
)
# Instructions in the action-wire error Display (FDE 0x46ef710, 14,879 bytes) that take each formatter address.
CALLERS = {0x4228d60: 0x46f2fc6, 0x4228de0: 0x46f0b6e}
CALLER = (0x46ef710, 0x46ef710 + 14879)


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        if sha(self.data) != TARGET_SHA:
            raise SystemExit("target digest differs")
        self.sections = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in ELFFile(open(path, "rb")).iter_sections()
                         if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]

    def read(self, va, size):
        for addr, length, offset in self.sections:
            if addr <= va and va + size <= addr + length:
                return self.data[offset + va - addr:offset + va - addr + size]
        raise ValueError("unmapped %x" % va)


def build(out):
    env = dict(os.environ, RUSTFLAGS="-Csave-temps", CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                    "--manifest-path", str(PACKET / "harness/Cargo.toml"), "--", "-Clinker=true"], check=True, env=env)
    deps = out / "release" / "deps"
    return sorted(p for p in deps.glob("display_thunks-*.display_thunks.*.rcgu.o") if "no-opt" not in p.name)


def collect(paths):
    found = {}
    for path in paths:
        elf = ELFFile(open(path, "rb"))
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for sym in symbols:
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for key, _, _, needle, *_ in WINDOWS:
                if needle not in sym.name:
                    continue
                section = elf.get_section(sym["st_shndx"])
                low, size = sym["st_value"], sym["st_size"]
                rows = []
                rela = elf.get_section_by_name(".rela" + section.name)
                for r in rela.iter_relocations() if rela else ():
                    if not low <= r["r_offset"] < low + size:
                        continue
                    ref = symbols[r["r_info_sym"]]
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    row = {"offset": r["r_offset"] - low, "width": 4, "kind": r["r_info_type"],
                           "addend": r["r_addend"], "symbol": name}
                    home = elf.get_section(ref["st_shndx"]) if isinstance(ref["st_shndx"], int) else None
                    if home is not None and not home["sh_flags"] & 4 and ref["st_size"]:
                        at = ref["st_value"] + r["r_addend"] + 4
                        row["data"] = home.data()[at:ref["st_value"] + ref["st_size"]].hex()
                    rows.append(row)
                if key in found:
                    raise SystemExit("two functions for " + key)
                found[key] = (section.data()[low:low + size], rows, sym.name)
    return found


def check(image, found):
    """Compare bodies and resolve every relocation field in the target."""
    records, problems, slots = [], [], {}
    starts = {w[0]: w[1] for w in WINDOWS}
    for key, start, end, _, component, dependency, label in WINDOWS:
        code, rows, symbol = found[key]
        target = image.read(start, end - start)
        result = compare(code, target, rows)
        if not result["relocation_qualified"]:
            problems.append("%s differs outside relocations at %s" % (key, result["non_relocation_difference_offsets"]))
        for row in rows:
            dest = start + row["offset"] + 4 + struct.unpack_from("<i", target, row["offset"])[0]
            row["target"] = hex(dest)
            owner = [k for k, _, _, needle, *_ in WINDOWS if needle in row["symbol"]]
            if owner:
                if dest != starts[owner[0]]:
                    problems.append("%s: %s resolves to %x" % (key, row["symbol"], dest))
            elif "data" in row:
                if image.read(dest, len(row["data"]) // 2).hex() != row["data"]:
                    problems.append("%s: literal at %x differs" % (key, dest))
            elif row["symbol"].startswith("anon.") and key == "nonzero":
                # core::fmt::nums two-digit lookup table, defined in cores own unit and imported by ThinLTO.
                if image.read(dest, 200) != "".join("%02d" % n for n in range(100)).encode():
                    problems.append("%s: digit table at %x differs" % (key, dest))
            elif row["kind"] == 9:
                if slots.setdefault(row["symbol"], dest) != dest:
                    problems.append("%s: %s uses two GOT slots" % (key, row["symbol"]))
            else:
                problems.append("%s: unchecked relocation %s" % (key, row["symbol"]))
        record = {"id": "node115-action-wire-display-thunks-%x" % start, "label": label, "component": component,
                  "start": start, "end": end, "symbol": symbol, "target_body_sha256": sha(target),
                  "source_body_sha256": sha(code), "comparison": {k: result[k] for k in
                  ("bytes", "raw_equal_bytes", "relocation_bytes", "equal_non_relocation_bytes")},
                  "relocations": rows}
        if dependency:
            record["dependency"] = dependency
        records.append(record)
    for formatter, site in CALLERS.items():
        insn = image.read(site, 7)
        dest = site + 7 + struct.unpack_from("<i", insn, 3)[0]
        if insn[:3] != bytes.fromhex("488d05") or dest != formatter or not CALLER[0] <= site < CALLER[1]:
            problems.append("caller %x does not take %x" % (site, formatter))
    return records, problems, slots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite records.json and body.bin from a fresh build")
    args = parser.parse_args()
    image = Image(TARGET)
    with tempfile.TemporaryDirectory(prefix="display-thunks-") as tmp:
        found = collect(build(Path(tmp)))
    missing = [w[0] for w in WINDOWS if w[0] not in found]
    if missing:
        raise SystemExit("not built: %s" % missing)
    records, problems, slots = check(image, found)
    offset, body = 0, b""
    for record, window in zip(records, WINDOWS):
        record["source_offset"] = offset
        code = found[window[0]][0]
        body += code
        offset += len(code)
        c = record["comparison"]
        print("%-8s %x..%x %4d bytes, raw equal %d, relocation bytes %d, equal outside them %d" % (
            window[0], record["start"], record["end"], c["bytes"], c["raw_equal_bytes"], c["relocation_bytes"],
            c["equal_non_relocation_bytes"]))
    for name, slot in sorted(slots.items()):
        print("GOT slot %x for %s" % (slot, name))
    doc = {"schema_version": 1, "packet": PACKET.name,
           "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA}, "records": records}
    if args.write:
        (PACKET / "body.bin").write_bytes(body)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    else:
        if (PACKET / "body.bin").read_bytes() != body:
            problems.append("body.bin differs from the build")
        if json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104) != json.loads(json.dumps(doc)):
            problems.append("records.json differs from the build")
    for p in problems:
        print("PROBLEM", p)
    print("FAIL" if problems else "OK: %d windows, %d bytes" % (len(records), len(body)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
