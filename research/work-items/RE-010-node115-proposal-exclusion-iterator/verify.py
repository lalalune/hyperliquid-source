#!/usr/bin/env python3
"""RE-010. Static node #115 proposal exclusion iteration. MIT."""
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"

# Decode from the FDE starts. Retain these inclusive instruction ranges only.
SELECT = {
    0x2484830: [(0x24848d0, 0x24848d8), (0x24848ed, 0x2484933), (0x2484a00, 0x2484a08),
                (0x2484ba6, 0x2484bc3)],
    0x3c43f00: [(0x3c4415b, 0x3c44171)],
    0x3c44290: [(0x3c4454f, 0x3c44568)],
    0x3c4ac20: [(0x3c4ac40, 0x3c4ac4b), (0x3c4ac6d, 0x3c4ac7c), (0x3c4acd9, 0x3c4acec),
                (0x3c4ad5c, 0x3c4ad8a)],
    0x37c5980: [(0x37c5981, 0x37c598d), (0x37c59c3, 0x37c59c6), (0x37c5b41, 0x37c5b65)],
    0x3c47b60: [(0x3c47b81, 0x3c47b9b), (0x3c47dbb, 0x3c47fd6), (0x3c47fe0, 0x3c48128),
                (0x3c48243, 0x3c48328), (0x3c48373, 0x3c48381), (0x3c4840d, 0x3c48430),
                (0x3c4846d, 0x3c48472)],
    0x3ed2180: [(0x3ed21f9, 0x3ed2206), (0x3ed2238, 0x3ed2241)],
    0x43bbe20: [(0x43bbe46, 0x43bbe55), (0x43bbe60, 0x43bbe69)],
}
CALLS = {
    0x2484923: (0x64e5bc8, 0x3c47b60),
    0x2484bc3: (0x64e5bd0, 0x3c348b0),
    0x3c482d4: (0x64e7098, 0x3c3ae00),
    0x3c48322: (0x64e6690, 0x43bbe20),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(image, text, start, end):
    command = ["objdump", "-d", "-M", "intel", "--insn-width=16",
               f"--start-address={start:#x}", f"--stop-address={end:#x}", NODE]
    rows = {}
    cursor = start
    for line in subprocess.check_output(command, env=dict(os.environ, LC_ALL="C"), text=True).splitlines():
        cols = line.strip().split("\t")
        if len(cols) < 3 or not cols[0].endswith(":"):
            continue
        va = int(cols[0][:-1], 16)
        raw = bytes.fromhex(cols[1])
        pos = text["offset"] + va - text["address"]
        check(va == cursor and raw and image[pos:pos+len(raw)] == raw, f"decode gap at {cursor:#x}")
        cursor += len(raw)
        rows[va] = raw, " ".join(cols[2].split("<")[0].split())
    check(cursor == end, f"short decode {start:#x}")
    return rows


def reference(code, at, opcode, dest):
    raw = code[at]
    check(raw[:-4] == bytes.fromhex(opcode) and at+len(raw)+int.from_bytes(raw[-4:], "little", signed=True) == dest,
          f"reference at {at:#x}")


def verify_flow(code):
    reference(code, 0x3c44162, "488d35", 0x7b99db)
    reference(code, 0x3c44556, "488d15", 0x7b99db)
    reference(code, 0x3c4ac7c, "4c8b25", 0x64dfb50)
    reference(code, 0x3c4ad8a, "0f84", 0x3c4acde)
    reference(code, 0x3c47e12, "0f100d", 0x7bbfcf)
    reference(code, 0x3c47eb9, "e8", 0x3ed2180)
    reference(code, 0x3c48030, "e8", 0x37c5980)
    reference(code, 0x3c48038, "0f85", 0x3c480df)
    reference(code, 0x3c48128, "e8", 0x4716cc0)
    for va, (slot, _) in CALLS.items():
        reference(code, va, "ff15", slot)
    for va in (0x3c482df, 0x3c482ea, 0x3c482f5, 0x3c48307):
        reference(code, va, "0f82", 0x3c4846d)
    reference(code, 0x3c482fe, "0f84", 0x3c48010)
    reference(code, 0x3c48317, "0f85", 0x3c47fe0)
    reference(code, 0x3c48328, "e9", 0x3c47fe0)
    check(code[0x3c47f6a][-4:] == (2).to_bytes(4, "little"), "fixed pair count")
    check(code[0x3c47e21][-4:] == bytes.fromhex("0000dead"), "second suffix")
    check(code[0x3c47f17][-1] == 0x32, "optional prefix")
    check(code[0x3c48304] == bytes.fromhex("4c01e3"), "sum")


def main():
    image = NODE.read_bytes()
    check(sha256(image).hexdigest() == TARGET, "wrong Linux node #115 image")
    sec = {s["name"]: s for s in sections(image)}

    def data(key):
        s = sec[key]
        return image[s["offset"]:s["offset"]+s["size"]]

    ro = data(".rodata")
    for va, content in [(0x7b99db, b"non_circulating_users"), (0x7bbfcf, bytes(16))]:
        pos = va - sec[".rodata"]["address"]
        check(pos >= 0 and ro[pos:pos+len(content)] == content, f"literal {va:#x}")
    rel = {q: (info, addend) for q, info, addend in struct.iter_unpack("<QQq", data(".rela.dyn"))}
    for slot, dest in CALLS.values():
        check(rel[slot] == (8, dest), f"RELATIVE {slot:#x}")
    info, addend = rel[0x64dfb50]
    offset, = struct.unpack_from("<I", data(".dynsym"), (info >> 32)*24)
    check((info & 0xffffffff, addend) == (6, 0) and data(".dynstr")[offset:offset+7] == b"memcmp\0",
          "memcmp import")

    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    code = {}
    lines = ["fde_start\tend\tinstruction_va\tbytes\tGNU_Intel"]
    for start, ranges in SELECT.items():
        end = frames[start]["end"]
        rows = decode(image, sec[".text"], start, end)
        for lo, hi in ranges:
            check(lo in rows and hi in rows, "unaligned range")
            for va, (raw, text) in rows.items():
                if lo <= va <= hi:
                    code[va] = raw
                    lines.append(f"{start:#x}\t{end:#x}\t{va:#x}\t{raw.hex()}\t{text}")
    verify_flow(code)
    if sys.argv[1:] == ["--dump"]:
        print("\n".join(lines))
        return
    # Displayed GNU instruction spelling varies by release. Recheck every
    # recorded extent, instruction boundary, and raw byte, ignoring spelling.
    expected = (HERE / "sites.tsv").read_text().splitlines()
    check([s.split("\t")[:4] for s in lines] == [s.split("\t")[:4] for s in expected],
          "selection differs from sites.tsv")
    controls = [0x3c44162, 0x3c4ad8a, 0x3c47e12, 0x3c47e21, 0x3c47f17, 0x3c47f6a, 0x3c48030,
                0x3c48038, 0x3c48128, 0x3c482fe, 0x3c48304, 0x3c48307, 0x3c48317, 0x3c48328, *CALLS]
    for va in controls:
        raw = code[va]
        try:
            verify_flow({**code, va: raw[:-1] + bytes([raw[-1] ^ 1])})
        except ValueError:
            continue
        raise ValueError(f"mutation accepted at {va:#x}")
    print("node115", TARGET)
    print(len(SELECT), "FDE extents decoded,", len(code), "selected instructions checked")
    print("2 rodata literals, 4 RELATIVE slots and the memcmp import checked")
    print(len(controls), "one-bit instruction mutations rejected")


if __name__ == "__main__":
    main()
