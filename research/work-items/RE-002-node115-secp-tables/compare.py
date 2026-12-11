"""Rebuild the public libsecp256k1 data objects and check their #115 references."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVES = {
    "0.10.0": "1433bd67156263443f14d603720b082dd3121779323fce20cba2aa07b874bc1b",
    "0.10.1": "d4387882333d3aa8cb20530a17c69a3752e97837832f34f6dccc760e715001d9",
    "0.11.0": "dcb913707158fadaf0d8702c2db0e857de66eb003ccfdda5924b5f5ac98efb38",
}
# One observed consuming instruction for each disjoint target table.
SITES = (0x632358A, 0x6328456, 0x632831E, 0x6334676, 0x6334536, 0x63381D2)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def contents(data, section):
    return data[section["offset"]:section["offset"] + section["size"]]


def hits(data, sample):
    check(sample, "empty sample")
    start = 0
    matches = []
    while (position := data.find(sample, start)) >= 0:
        matches.append(position)
        start = position + 1
    return matches


def build(cc, src, unit, work, precision):
    obj = work / f"{unit}-{precision}.o"
    subprocess.run([cc, "-c", "-O2", "-fdata-sections", "-DUSE_EXTERNAL_DEFAULT_CALLBACKS=1",
                    "-DECMULT_WINDOW_SIZE=15", f"-DECMULT_GEN_PREC_BITS={precision}", "-I", str(src),
                    "-I", str(src / "include"), str(src / "src" / f"{unit}.c"), "-o", str(obj)], check=True)
    image = obj.read_bytes()
    layout = sections(image)
    named = {s["name"]: s for s in layout}
    names = contents(image, named[".strtab"])
    result = {}
    for name, info, _, idx, offset, size in struct.iter_unpack("<IBBHQQ", contents(image, named[".symtab"])):
        if info != 0x11:  # STB_GLOBAL, STT_OBJECT
            continue
        symbol = names[name:names.index(0, name)].decode()
        section = layout[idx]
        check((section["name"], offset, section["size"]) == (".rodata." + symbol, 0, size), symbol)
        check(not any(s["name"] == ".rela" + section["name"] for s in layout), "relocated data")
        result[symbol] = contents(image, section)
    check(len(result) == (2 if unit == "precomputed_ecmult" else 1), "unexpected object symbols")
    return result


def compare(cache, cc, target):
    image = target.read_bytes()
    check(digest(image) == TARGET, "#115 digest")
    layout = sections(image)
    named = {s["name"]: s for s in layout}
    ro = named[".rodata"]
    data = contents(image, ro)
    records = []
    unique = set()
    for version, checksum in ARCHIVES.items():
        archive = cache / f"secp256k1-sys-{version}.crate"
        check(digest(archive.read_bytes()) == checksum, str(archive))
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with tarfile.open(archive) as package:
                package.extractall(work, filter="data")
            src = work / f"secp256k1-sys-{version}" / "depend" / "secp256k1"
            for unit in ("precomputed_ecmult", "precomputed_ecmult_gen"):
                for name, table in sorted(build(cc, src, unit, work, 4).items()):
                    addresses = [ro["address"] + off for off in hits(data, table)]
                    check(len(addresses) == (2 if unit == "precomputed_ecmult" else 1), name)
                    mutated = bytearray(table)
                    mutated[len(mutated) // 2] ^= 1
                    check(not hits(data, mutated), "single-bit control matched")
                    records.append(dict(release=version, archive_sha256=checksum, symbol=name, bytes=len(table),
                                        sha256=digest(table), addresses=list(map(hex, addresses))))
                    unique.update((addr, len(table)) for addr in addresses)
            if version == "0.10.0":
                alt, = build(cc, src, "precomputed_ecmult_gen", work, 2).values()
                check(not hits(data, alt), "alternate precision generator table matched")
                control = dict(bytes=len(alt), sha256=digest(alt), target_occurrences=0)
    spans = sorted(unique)
    check(all(a + n <= b for (a, n), (b, _) in zip(spans, spans[1:])), "overlapping table spans")
    relocations = {slot: addend for slot, info, addend in struct.iter_unpack("<QQq", contents(image, named[".rela.dyn"])) if info == 8}
    _, frames = eh_frame_records(image, layout)
    text = named[".text"]
    refs = []
    for site in SITES:
        frame, = (f for f in frames if f["start"] <= site and site + 7 <= f["end"])
        disasm = subprocess.check_output(["objdump", "-d", "-w", f"--start-address={frame['start']}",
                                          f"--stop-address={site + 7}", str(target)], text=True)
        insn, = (line.strip() for line in disasm.splitlines() if re.match(fr"^\s*{site:x}:", line))
        pos = text["offset"] + site - text["address"]
        raw = image[pos:pos + 7]
        check(raw[:3].hex() in {"4c8d15", "480305", "48030d"}, "unexpected consuming instruction")
        pointer = site + 7 + struct.unpack_from("<i", raw, 3)[0]
        indirect = raw[1] == 3
        if indirect:
            got = named[".got"]
            check(got["address"] <= pointer < got["address"] + got["size"], "unexpected GOT slot")
        addr = relocations[pointer] if indirect else pointer
        refs.append(dict(site=hex(site), opcode=raw.hex(), frame=[hex(frame["start"]), hex(frame["end"])],
                         got=hex(pointer) if indirect else None, table=hex(addr)))
        check("%rip" in insn and f"# {pointer:x} " in insn, "instruction boundary/displacement")
    check({int(r["table"], 16) for r in refs} == {a for a, _ in spans}, "missing target reference")
    return dict(target_sha256=TARGET, objects=records, read_only_bytes=sum(n for _, n in spans),
                table_occurrences=len(spans), witnesses=refs, precision_two_control=control)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="directory containing the three .crate archives")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    print(json.dumps(compare(args.cache, args.cc, args.target), indent=2))
