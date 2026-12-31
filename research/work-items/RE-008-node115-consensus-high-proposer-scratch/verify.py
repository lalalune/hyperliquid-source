"""Static comparison of the proposer fallback scratch sort and its callees."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORDER = ROOT / "research/work-items/RE-008-node115-consensus-high-proposer-order"
PIVOTS = ROOT / "research/work-items/RE-008-node115-consensus-high-proposer-pivots"
prior = runpy.run_path(str(ORDER / "verify.py"))
Image, output, digest, require = (prior[k] for k in ("Image", "output", "digest", "require"))
NODE, SHA = prior["NODE"], prior["SHA"]
START, END = 0x54011A0, 0x5401781
PANIC = "_RNvNtNtNtNtCsgEmfK2I1SDS_4core5slice4sort6shared9smallsort22panic_on_ord_violation"
FOUR = "sort4_stable"
OFFSETS = {104: FOUR, 115: FOUR, 367: "memcmp", 501: "memcmp", 784: "memcmp",
           915: "memcmp", 1195: "memcmp", 1297: "memcmp", 1467: PANIC,
           1493: "memcpy", 1501: "_Unwind_Resume"}


def read_va(elf, section, addr, size):
    m = re.search(rf"\]\s+\.{section}\s+PROGBITS\s+(\w+)\s+(\w+)\s+(\w+)",
                  output("readelf", "-WS", elf.path))
    base, off, length = [int(x, 16) for x in m.groups()]
    require(base <= addr <= base + length - size, "section bounds")
    return elf.data[addr-base+off:addr-base+off+size]


def dynamic(elf, panic_va):
    rels = output("readelf", "-Wr", elf.path)

    def slot(pattern):
        [addr] = re.findall(r"^(\w+)\s+\w+\s+R_X86_64_" + pattern + "$", rels, re.M)
        return int(addr, 16)

    return dict(memcmp=elf.slot,
                memcpy=slot(r"GLOB_DAT\s+0+ memcpy@GLIBC_2\.14 \+ 0"),
                panic=slot(rf"RELATIVE\s+{panic_va:x}"),
                unwind=slot(r"JUMP_SLOT\s+0+ _Unwind_Resume@GCC_3\.0 \+ 0"))


def decode(body, va, fields, dest):
    require(len(body) == END - START, "extent")
    require([r["offset"] for r in fields] == list(OFFSETS), "relocation offsets")
    for field in fields:
        off = field["offset"]
        name = OFFSETS[off]
        direct = name in (FOUR, "_Unwind_Resume")
        opcode = b"\xe8" if direct else b"\xff\x15"
        require(body[off-len(opcode):off] == opcode, "call kind")
        require(field["kind"] == (4 if direct else 9) and field["width"] == 4
                and field["callee"] == name, "ELF relocation")
        target = va + off + 4 + struct.unpack_from("<i", body, off)[0]
        require(target == dest[name], "wrong call target")


def destinations(elf, body, va, four_va, panic_va):
    slots = dynamic(elf, panic_va)
    plt = va + len(body) + struct.unpack_from("<i", body, len(body)-4)[0]
    stub = read_va(elf, "plt", plt, 6)
    require(stub[:2] == b"\xff\x25" and
            plt + 6 + struct.unpack_from("<i", stub, 2)[0] == slots["unwind"], "unwind PLT")
    return {FOUR: four_va, "memcmp": slots["memcmp"], "memcpy": slots["memcpy"],
            PANIC: slots["panic"], "_Unwind_Resume": plt, "unwind_slot": slots["unwind"]}


def static_fields(elf, va, four_va):
    fields = []
    for line in elf.rels.splitlines():
        if not re.match(r"^[0-9a-f]{16}\s", line):
            continue
        addr, info, kind, value, symbol, sign, add = line.split()
        off = int(addr, 16) - va
        if not (0 <= off < END - START):
            continue
        name = OFFSETS[off]
        addend = int(sign + add, 16)
        if name == FOUR:
            require(symbol == ".text" and int(value, 16) == elf.text[0]
                    and elf.text[0] + addend + 4 == four_va, "section addend")
        else:
            require(symbol == name and addend == -4, "symbol or addend")
        fields.append(dict(offset=off, width=4, kind=int(info, 16) & 0xffffffff,
                           addend=addend, callee=name, symbol=symbol))
    return fields


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=ORDER / "harness",
                       env=env, check=True)
        elf = Image(Path(tmp) / "target/release/proposer_order")

        def symbol(name, length):
            [(addr, _, sym)] = [s for s in elf.symbols if s[1] == length and name in s[2]]
            return addr, sym

        va, sym = symbol("31small_sort_general_with_scratch17h", END - START)
        four, _ = symbol("12sort4_stable17h", 444)
        panic, _ = symbol(PANIC, 29)
        src = elf.body(va, va + END - START)
        fields = static_fields(elf, va, four)
        dest = destinations(elf, src, va, four, panic)
        decode(src, va, fields, dest)
        return (dict(start=START, end=END, source_offset=0, source_va=va, source_symbol=sym,
                     source_body_sha256=digest(src), source_dest=dest, relocations=fields),
                src, elf.body(four, four+444))


def compare(row, src, dst):
    decode(src, row["source_va"], row["relocations"], row["source_dest"])
    decode(dst, START, row["relocations"], row["target_dest"])
    mask = {i for off in OFFSETS for i in range(off, off+4)}
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(set(diff) <= mask, "unmasked mismatch")
    return dict(raw_difference_offsets=diff, equal_non_relocation_bytes=len(src)-len(mask),
                raw_equal_bytes=len(src)-len(diff))


def verify_four(node, row, compiled):
    pivots = runpy.run_path(str(PIVOTS / "verify.py"))
    four = 0x53DF410
    pivots["check_body"](four, compiled, row["source_dest"][FOUR],
                         row["source_dest"]["memcmp"], pivots["expected_fields"](four))
    dst = node.body(four, four+444)
    pivots["check_body"](four, dst, four, node.slot, pivots["expected_fields"](four))
    mask = {i for off in pivots["HELPERS"][four][2] for i in range(off, off+4)}
    require(all(i in mask or x == y for i, (x, y) in enumerate(zip(compiled, dst))),
            "wrong sort4_stable specialization")


def check_target(node, row, src, four):
    dst = node.body(START, END)
    verify_four(node, row, four)
    require(row["start"] == START and row["end"] == END and digest(src) == row["source_body_sha256"]
            and digest(dst) == row["target_body_sha256"] and dst.hex() == row["target_hex"],
            "excerpts")
    require(row["target_dest"] == destinations(node, dst, START, 0x53df410, 0x1686060),
            "target binding")
    require(row["comparison"] == compare(row, src, dst), "metrics")
    for side in range(2):
        pair = [bytearray(src), bytearray(dst)]
        for i in range(len(src)):
            pair[side][i] ^= 1
            try:
                compare(row, *pair)
            except ValueError:
                pair[side][i] ^= 1
                continue
            raise ValueError(f"mutation survived at {i}")
    print(hex(START), row["comparison"], "mutations rejected", 2*len(src))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = output("rustc", "+1.95.0", "-V").strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    require("registry+" not in (ORDER / "harness/Cargo.lock").read_text(), "registry dependency")
    print(HERE.name, SHA, version, output("readelf", "--version").splitlines()[0])
    (ROOT / "work").mkdir(exist_ok=True)
    row, src, four = build()
    require((row, src, four) == build(), "independent builds differ")
    print("two fresh offline builds", len(src), digest(src))
    node = Image(NODE)
    dst = node.body(START, END)
    row.update(target_hex=dst.hex(), target_body_sha256=digest(dst),
               target_dest=destinations(node, dst, START, 0x53df410, 0x1686060))
    row["comparison"] = compare(row, src, dst)
    print(row["source_symbol"], hex(row["source_va"]))
    for label in ("source_dest", "target_dest"):
        print(label, {k: hex(v) for k, v in row[label].items()})
    check_target(node, row, src, four)
    packet = dict(target_sha256=SHA, compiler=version, records=[row], sort4_sha256=digest(four))
    for name, data in [("records.json", (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()),
                       ("bodies.bin", src), ("sort4.bin", four)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)


if __name__ == "__main__":
    main()
