#!/usr/bin/env python3
"""Rebuild and compare the derived Debug of the consensus block time newtype Time(NaiveDateTime)
of node 115 (0x5960990). The captured binary is only read."""
import argparse
import hashlib
import io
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
# key, start, end (exclusive), object symbol substrings, component, dependency, label
WINDOWS = (
    ("time", 0x5960990, 0x5960b18, ("consensus_time_debug..Time$u20$as$u20$core..fmt..Debug",), "consensus", None,
     "consensus block Time(chrono::NaiveDateTime) derived Debug::fmt, debug_tuple with NaiveDateTime Debug inlined (0x5960990)"),
)
CHRONO = {0x1628bc0: "NaiveDate", 0x162a760: "NaiveTime"}
VTABLE = 0x64b6b40
BLOCK_DEBUG = (0x5941bb0, 0x5941c58)


def _strict_object_pairs_216_2234(pairs):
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
        elf = ELFFile(open(path, "rb"))
        self.relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}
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
                    "--manifest-path", str(PACKET / "harness/Cargo.toml")], check=True, env=env)
    deps = out / "release" / "deps"
    global LINKED
    LINKED = (out / "release" / "consensus_time_debug").read_bytes()
    return sorted(p for p in deps.glob("consensus_time_debug-*.consensus_time_debug.*.rcgu.o") if "no-opt" not in p.name)


def collect(paths):
    found = {}
    for path in paths:
        elf = ELFFile(open(path, "rb"))
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for sym in symbols:
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for key, _, _, needles, *_ in WINDOWS:
                if not any(n in sym.name for n in needles):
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


def labels():
    out = {}
    for shard in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(shard.read_text())["windows"]:
            if w.get("target") == "node115":
                out[w["start"]] = w["label"]
    return out


def check_anon(image, name, dest):
    """Literals that ThinLTO imports from core: compare them with the same symbol in the linked harness."""
    elf = ELFFile(io.BytesIO(LINKED))
    sym = [x for x in elf.get_section_by_name(".symtab").iter_symbols() if x.name == name]
    if len(sym) != 1:
        return ["%s not in the linked harness" % name]
    sym = sym[0]
    home = elf.get_section(sym["st_shndx"])
    data = home.data()[sym["st_value"] - home["sh_addr"]:][:sym["st_size"]]
    if not home["sh_flags"] & 1:
        return [] if image.read(dest, len(data)) == data else ["literal at %x differs" % dest]
    out = []
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    names = {x["st_value"]: x.name for x in elf.get_section_by_name(".symtab").iter_symbols()
             if x["st_info"]["type"] == "STT_FUNC"}
    target = image.read(dest, len(data))
    for at in range(0, len(data), 8):
        mine, theirs = rel.get(sym["st_value"] + at), image.relative.get(dest + at)
        if mine is None and theirs is None:
            if data[at:at + 8] != target[at:at + 8]:
                out.append("vtable word %x+%d differs" % (dest, at))
        elif mine is None or theirs is None:
            out.append("vtable word %x+%d: relocation on one side only" % (dest, at))
        else:
            method = names.get(mine, "")
            words = [w for w in ("PadAdapter", "write_str", "write_char", "write_fmt") if w in method]
            label = labels().get(theirs, "")
            if "PadAdapter" not in words or not all(w in label for w in words):
                out.append("vtable slot %x+%d -> %x (%s) vs %s" % (dest, at, theirs, label, method))
            else:
                print("vtable %x+%d -> %x, %s" % (dest, at, theirs, label))
    return out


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
            owner = [k for k, _, _, needles, *_ in WINDOWS if any(n in row["symbol"] for n in needles)]
            if owner:
                if dest != starts[owner[0]]:
                    problems.append("%s: %s resolves to %x" % (key, row["symbol"], dest))
            elif "data" in row:
                if image.read(dest, len(row["data"]) // 2).hex() != row["data"]:
                    problems.append("%s: literal at %x differs" % (key, dest))
            elif row["symbol"].startswith("anon."):
                problems.extend("%s: %s" % (key, p) for p in check_anon(image, row["symbol"], dest))
            elif row["kind"] == 9:
                if slots.setdefault(row["symbol"], dest) != dest:
                    problems.append("%s: %s uses two GOT slots" % (key, row["symbol"]))
            else:
                problems.append("%s: unchecked relocation %s" % (key, row["symbol"]))
        record = {"id": "node115-consensus-time-debug-%x" % start, "label": label, "component": component,
                  "start": start, "end": end, "symbol": symbol, "target_body_sha256": sha(target),
                  "source_body_sha256": sha(code), "comparison": {k: result[k] for k in
                  ("bytes", "raw_equal_bytes", "relocation_bytes", "equal_non_relocation_bytes")},
                  "relocations": rows}
        if dependency:
            record["dependency"] = dependency
        records.append(record)
    for name, slot in slots.items():
        dest = image.relative.get(slot)
        want = [a for a, n in CHRONO.items() if "chrono" in name and n in name]
        if not want or dest != want[0]:
            problems.append("GOT slot %x for %s holds %s" % (slot, name, dest and hex(dest)))
    if image.relative.get(VTABLE + 0x18) != WINDOWS[0][1]:
        problems.append("vtable %x does not hold the Time formatter" % VTABLE)
    if struct.unpack_from("<QQ", image.read(VTABLE + 8, 16)) != (12, 4):
        problems.append("vtable %x size/align is not 12/4" % VTABLE)
    code = image.read(BLOCK_DEBUG[0], BLOCK_DEBUG[1] - BLOCK_DEBUG[0])
    users = [BLOCK_DEBUG[0] + i for i in range(len(code) - 7) if code[i:i + 3] == bytes.fromhex("488d2d")
             and BLOCK_DEBUG[0] + i + 7 + struct.unpack_from("<i", code, i + 3)[0] == VTABLE]
    if len(users) != 1:
        problems.append("Block Debug does not take the Time vtable once: %s" % users)
    return records, problems, slots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite records.json and body.bin from a fresh build")
    args = parser.parse_args()
    image = Image(TARGET)
    with tempfile.TemporaryDirectory(prefix="time-debug-") as tmp:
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
        if json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234) != json.loads(json.dumps(doc)):
            problems.append("records.json differs from the build")
    for p in problems:
        print("PROBLEM", p)
    print("FAIL" if problems else "OK: %d windows, %d bytes" % (len(records), len(body)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
