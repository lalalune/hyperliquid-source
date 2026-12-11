"""Rebuild the sixteen consecutive arithmetic FDEs at the end of node #115 .text."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
FMA = PACKET.parent / "RE-002-node115-public-rust-dependency-recovery/fma"
sys.path.insert(0, str(FMA))
from cohort import origin
from compare import Image, Object, RUST_SRC, TARGET_SHA, need, sha
from fallback import compile_object

# Prior compiler-runtime/rounding source packets give the linked placement of
# these full .rodata entries. Address reuse across helpers is intentional.
CONSTANTS = {
    "000000000000f03f": 0x4592b0,
    "0000000000000080": 0x459458,
    "000000000000f0bf": 0x458dc8,
    "00000000000000800000000000000080": 0x4559c0,
    "ffffffffffffdf3fffffffffffffdf3f": 0x450e60,
}
ARITHMETIC = {
    "__umodti3": 0x63efd70, "libm_math5round5round": 0x63efe40,
    "__udivti3": 0x63efec0, "libm_math5trunc5trunc": 0x63eff80,
    "libm_math5floor5floor": 0x63effe0, "__powidf2": 0x63f0080,
    "__floatuntidf": 0x63f00d0, "__floattidf": 0x63f0160, "libm_math4ceil4ceil": 0x63f08e0,
}


def find_definition(table, selector):
    # The C ABI names coexist with internal Rust names ending in the same text.
    matches = []
    for line in table:
        fields = line.split()
        if len(fields) < 3 or fields[-2] not in ("t", "T", "W"):
            continue
        symbol = fields[-1]
        if (symbol == selector if selector.startswith("__") else origin(symbol).endswith(origin(selector))):
            matches.append((line.split(":")[1], symbol))
    need(len(matches) == 1, f"one defined source function for {selector}")
    return matches[0]


def relocations(obj, symbols, func):
    for section in obj.sh:
        if section[1] != 4 or section[7] != func["section"]:
            continue
        need(section[6] == obj.names.index(".symtab") and section[9] == 24, "function SHT_RELA")
        for pos in range(section[4], section[4] + section[5], 24):
            off, info, addend = struct.unpack_from("<QQq", obj.data, pos)
            yield off, info & 0xffffffff, addend, symbols[info >> 32]


def referenced_constant(obj, symbol):
    section = obj.sh[symbol["section"]]
    width = section[9]
    need(section[2] & 16 and width in (8, 16), "fixed-width SHF_MERGE constant")
    start = symbol["value"]
    value = obj.contents(symbol["section"])[start:start+width]
    need(len(value) == width, "full source constant")
    return value


def measure(obj, name, address, target, previous, fallback):
    symbols = obj.symbols(obj.names.index(".symtab"))
    func, = [s for s in symbols if s["name"] == name and s["info"] & 15 == 2 and s["section"]]
    raw = obj.contents(func["section"])
    need(func["value"] == 0 and func["size"] == len(raw), "complete ELF FUNC section")
    end = address + len(raw)
    need(target.fde_of(address) == (address, end), "matching complete target FDE")
    prior_fields = {r["offset"]: r for r in previous["source_relocations"]} if previous else {}
    linked = bytearray(raw)
    fields = []
    for off, kind, addend, symbol in relocations(obj, symbols, func):
        need(kind in (2, 4) and addend == -4 and 0 <= off <= len(raw)-4, "source PC-relative field")
        need(raw[off:off+4] == bytes(4), "unrelocated field")
        ref = symbol["name"] or obj.names[symbol["section"]]
        field = {"offset": off, "kind": kind, "addend": addend, "symbol": ref}
        if previous:
            prior = prior_fields.pop(off)
            need(prior["kind"] == kind and prior["addend"] == addend, "FMA relocation type")
            if "source_symbol" in prior:
                need(ref == prior["source_symbol"], "fallback literal identity")
                dest = int(prior["target_va"], 16)
                data = referenced_constant(obj, symbol)
                need(data.hex() == fallback["constants"][ref]["bytes"] and target.read(dest, len(data)) == data,
                     "checked fallback constant")
            else:
                need(origin(ref) == origin(prior["symbol"]), "FMA cross-CGU relocation identity")
                dest = int(prior["placement"], 16)
        else:
            need(kind == 2, "numeric constant PC32")
            data = referenced_constant(obj, symbol)
            dest = CONSTANTS[data.hex()]
            need(target.read(dest, len(data)) == data, "all bytes of linked numeric constant")
            field["constant_hex"] = data.hex()
        struct.pack_into("<i", linked, off, dest+addend-(address+off))
        field["placement"] = hex(dest)
        fields.append(field)
    need(not prior_fields, "all source relocation fields accounted for")
    captured = target.read(address, len(raw))
    need(linked == captured, "placed code equals captured bytes")
    if previous:
        need(sha(raw) == previous["source_sha256"] and sha(linked) == previous["placed_sha256"],
             "same FMA raw and placed bodies")
    need(bytes([linked[0] ^ 1])+linked[1:] != captured, "changed instruction rejected")
    if fields:
        bad = bytearray(linked)
        bad[fields[0]["offset"]] ^= 1
        need(bad != captured, "one-byte displacement change rejected")
    return {"symbol": name, "start": hex(address), "end": hex(end), "bytes": len(raw),
            "source_section_alignment": obj.sh[func["section"]][8],
            "raw_equal_bytes": sum(a == b for a, b in zip(raw, captured, strict=True)),
            "raw_equal": raw == captured, "source_body_sha256": sha(raw),
            "placed_sha256": sha(linked), "relocations": fields}, bytes(linked)


def main(archive, output):
    target_data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    need(sha(target_data) == TARGET_SHA, "target digest")
    target = Image(target_data)
    previous = json.loads((FMA/"cohort.json").read_text())
    fallback = json.loads((FMA/"fallback.json").read_text())
    cohort = [(address, name, None) for name, address in ARITHMETIC.items()]
    cohort.extend((int(e["start"], 16), e["symbol"], e) for e in previous["entries"])
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        seed, member, command = compile_object(archive, scratch)
        lib = scratch/"libbuiltins.rlib"
        table = subprocess.check_output(["nm", "-A", "--defined-only", "--no-demangle", lib],
                                        text=True, stderr=subprocess.DEVNULL).splitlines()
        objects = {member:seed}
        rows = []
        packed = bytearray()
        for address, selector, prior in sorted(cohort):
            member, symbol = find_definition(table, selector)
            if member not in objects:
                objects[member] = Object(subprocess.check_output(["ar", "p", lib, member]))
            row, linked = measure(objects[member], symbol, address, target, prior, fallback)
            row["member"] = member
            if prior is None:
                row["arithmetic_file_offset"] = len(packed)
                packed.extend(linked)
            rows.append(row)
    intervals = [(int(r["start"], 16),int(r["end"], 16)) for r in rows]
    first, last = intervals[0][0], intervals[-1][1]
    need([f for f in target.fdes if f[0]<last and f[1]>first] == intervals, "all FDEs in measured band")
    gaps = []
    for (_,end),(start,_) in zip(intervals,intervals[1:]):
        data = target.read(end, start-end)
        need(data == bytes([0xcc]) * len(data), "inter-function fill bytes")
        gaps.append({"start":hex(end),"end":hex(start),"bytes":len(data)})
    if output:
        output.write_bytes(packed)
    else:
        need(packed == (PACKET/"arithmetic.bin").read_bytes(), "packed arithmetic bodies")
    return {"target_sha256":TARGET_SHA,"rust_src_sha256":RUST_SRC,
            "compiler":subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).splitlines(),
            "command":command,"environment":{"RUSTC_BOOTSTRAP":"1"},"rows":rows,
            "arithmetic_bytes":len(packed),"arithmetic_file_sha256":sha(packed),
            "all_function_bytes":sum(r["bytes"] for r in rows),
            "raw_equal_bytes":sum(r["raw_equal_bytes"] for r in rows),"gap_bytes":sum(g["bytes"] for g in gaps),
            "gap_observations":gaps,"interval_bytes":last-first}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--emit-arithmetic",type=Path)
    args = parser.parse_args()
    print(json.dumps(main(args.archive.resolve(),args.emit_arithmetic),indent=2,sort_keys=True))
