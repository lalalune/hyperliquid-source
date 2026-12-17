"""Offline #115 comparison. Run from repository root with Python 3."""
import csv
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, JOIN = 0x38B5600, 0x38B5969, 0x38B576E
FOLDS = [0x37C1B60, 0x37C0890, 0x37C0BF0, 0x37C0DE0]
BUILD = Path("work/r38/release/examples/margin_dispatch")
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_va(file, section, addr, size):
    offset = addr - section["sh_addr"]
    require(0 <= offset <= section["sh_size"] - size, "section bounds")
    file.seek(section["sh_offset"] + offset)
    return file.read(size)


def decode(data, va):
    instructions = list(decoder.disasm(data, va))
    require(sum(i.size for i in instructions) == len(data), "partial decode")
    return instructions


def calls(ins):
    return [(i.address, int(i.op_str, 16)) for i in ins
            if i.mnemonic == "call" and i.op_str.startswith("0x")]


def predicates(ins, left, branch, count):
    tests = [(i, j) for i, j in zip(ins, ins[1:])
             if i.mnemonic == "cmp" and "bpl" in i.op_str]
    require(len(tests) == count, "predicate count")
    for i, j in tests:
        require(i.op_str.startswith("bpl,") == left and j.mnemonic == branch,
                "fold operand order or unsigned predicate")
    return tests[0][0].op_str + " " + branch


def graph(ins, target):
    # Contract only the two observed SETNE temporary copies. Both branch
    # paths reach the copy, with at most one unrelated intervening load.
    copies = {0x38B5644: "r12b, dl", 0x38B5767: "bl, al"} if target else {}
    sets = {0x38B563B: ("dl", "r12b"), 0x38B575E: ("al", "bl")} if target else {}
    slots = {}
    body = []
    for i in ins:
        slots[i.address] = len(body)
        if i.address in copies:
            require((i.mnemonic, i.op_str) == ("mov", copies[i.address]), "copy")
        else:
            body.append(i)
    result = []
    for i in body:
        op = i.op_str
        if i.address in sets:
            old, new = sets[i.address]
            require((i.mnemonic, op) == ("setne", old), "tag")
            op = new
        if i.mnemonic.startswith("j"):
            op = slots[int(op, 16)]
        if i.mnemonic == "call":
            op = "fold"  # destinations checked separately
        result.append((i.mnemonic, op))
    return result


def compare(data, built, va, expected):
    ins = decode(data, START)
    other = decode(built, va)
    require([v for _, v in calls(ins)] == FOLDS, "target calls")
    require([v for _, v in calls(other)] == expected, "built calls")
    require(graph(ins, True) == graph(other, False), "instruction graph")
    n = END - JOIN
    mask = {pc - JOIN + k for pc, _ in calls(ins) for k in range(1, 5)}
    require(len(mask) == 16 and min(mask) >= 0, "call offsets")
    raw = sum(x == y for x, y in zip(data[-n:], built[-n:]))
    require(all(x == y or pos in mask for pos, (x, y) in
                enumerate(zip(data[-n:], built[-n:]))), "dispatch bytes")
    print(f"parent {len(data)}/{len(built)} bytes {len(ins)}/{len(other)} instructions",
          f"jumps={sum(i.mnemonic.startswith('j') for i in ins)} graph OK")
    print(f"{JOIN:#x}..{END:#x} raw={raw}/{n} outside rel32={n-16}/{n-16}")
    for i in ins:
        if i.mnemonic in ("call", "ret", "setne") or i.address >= 0x38B5903 and (
                i.mnemonic.startswith("j") or i.op_str.startswith(("al,", "eax,"))):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def main():
    with NODE.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "digest")
        print("node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        sizes = {START: 873, 0x3CD80D0: 450, 0x4550EE0: 228, 0x45510D0: 226,
                 0x3F17DF0: 297, 0x4477D00: 2407, **dict.fromkeys(FOLDS, 481)}
        windows = {}
        with open("work/index/node-115-fde.tsv") as index:
            for row in csv.DictReader(index, delimiter="\t"):
                a = int(row["start_va"], 16)
                if a not in sizes:
                    continue
                p = int(row["fde_va"], 16)
                # #115 pcrel sdata4 initial location followed by range.
                _, back, rel, length = struct.unpack("<IIiI", read_va(f, eh, p, 16))
                require(p + 4 - back == int(row["cie_va"], 16) and p + 8 + rel == a
                        and length == sizes[a] and a + length == int(row["end_va"], 16),
                        "FDE mismatch")
                windows[a] = read_va(f, text, a, length)
        require(windows.keys() == sizes.keys(), "missing FDE")
        print(len(windows), "FDE headers verified")
    for a, pc in [(0x3F17DF0, 0x3F17E53), (0x4477D00, 0x4477DAE)]:
        require((pc, START) in calls(decode(windows[a], a)), "xref")
        print(f"{pc:x} call {START:x}")

    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                    "--release", "--example", "margin_dispatch", "--manifest-path", "src/node115-risk-margin-table/Cargo.toml"],
                   env=dict(os.environ, CARGO_TARGET_DIR=str(BUILD.parents[2].resolve())), check=True)
    symbols = {}
    with BUILD.open("rb") as f:
        text = ELFFile(f).get_section_by_name(".text")
        for line in subprocess.check_output(["nm", "-SC", BUILD], text=True).splitlines():
            fields = line.split(maxsplit=3)
            if len(fields) == 4 and fields[2] in ("t", "T"):
                a, n = (int(x, 16) for x in fields[:2])
                symbols[a] = (fields[3], n)

        def body(a):
            return read_va(f, text, a, symbols[a][1])

        va, = [a for a, (name, _) in symbols.items() if name == "margin_dispatch::compare"]
        r, = [a for a, (name, _) in symbols.items() if name.endswith("SmallMap<K,V>::range")]
        built = body(va)
        expected = [v for _, v in calls(decode(built, va))]
        require(len(set(expected)) == len(expected) == 4, "fold count")
        for j, (a, b) in enumerate(zip(FOLDS, expected)):
            x, y = decode(windows[a], a), decode(body(b), b)
            require(symbols[b][0].endswith("::try_fold"), "fold symbol")
            require([v for _, v in calls(x)].count(0x3CD80D0) == 1 and
                    [v for _, v in calls(y)].count(r) == 1, "range xrefs")
            print(f"{a:x}", predicates(x, j < 2, ["ja", "jb"][j % 2], 1),
                  f"vs {b:#x}", predicates(y, j < 2, ["jbe", "jae"][j % 2], 2))
        for a in (0x4550EE0, 0x45510D0):
            b, = [b for b, (name, n) in symbols.items()
                  if name.endswith("::partition_point") and n == sizes[a]]
            require(body(b) == windows[a], "partition bytes")
            for code, start, dest in [(windows[0x3CD80D0], 0x3CD80D0, a), (body(r), r, b)]:
                require(sum(v == dest for _, v in calls(decode(code, start))) == 2, "bounds")
            print(f"{a:x} {sizes[a]} bytes raw equal, two range calls")
    compare(windows[START], built, va, expected)
    for addr, reason in [(0x38B5908, "instruction graph"), (0x38B5832, "built calls")]:
        bad = bytearray(built)
        bad[addr - END] ^= 1
        try:
            compare(windows[START], bytes(bad), va, expected)
        except ValueError as e:
            require(str(e) == reason, "unexpected rejection")
            print(f"built bit flip corresponding to {addr:x} rejected: {e}")
        else:
            raise ValueError("mutation survived")


if __name__ == "__main__":
    main()
