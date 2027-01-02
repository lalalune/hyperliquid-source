"""Static replay for the integer dispatch and row formatter of node #115.

Run at the repository root with PYTHONPATH=tools. No captured code runs.
"""
import hashlib
import json
from pathlib import Path
import struct

import capstone
from abci_preflight_result115 import read_va
from compaction_data_row_115 import ROW_FORMAT
from elf_index import sections
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
APPLY = (0x60BF3A0, 0x60BF393, 0x60BF386, 0x60BF371, 0x60BF278,
         0x60BF2A5, 0x60BF278, 0x60BF3F6, 0x60BF3EC)
PARSE = (0x61D1480, 0x61D1B90, 0x61D1B30, 0x61D18A0, 0x61D1840,
         0x61D17D0, 0x61D1840, 0x61D1540, 0x61D1EF0)
EMIT = (0x60BAB78, 0x60BA678, 0x60BA678, 0x60BA8A8, 0x60BAF78,
        0x60BAF60, 0x60BAD90, 0x60BABB0, 0x60BA6B0)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def show(insn):
    print(f"{insn.address:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}".rstrip())


def main():
    if not __debug__:
        raise RuntimeError("Replay requires assertions")
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (digest(image) == TARGET):
        raise AssertionError()
    print("Linux x86-64 node #115", TARGET, "Capstone", capstone.__version__)
    secs = sections(image)
    starts = {0x60BEDC0, 0x60BA600, 0x5EED6F0, 0x5F06BB0, *PARSE}
    frames = {r["start"]: r for r in fde_extents(image)[1]
              if r["section"] == ".text" and r["start"] in starts}
    windows = {w["start"]: w for w in json.loads(
        Path("research/byte-windows.json").read_bytes())["windows"]
        if w["start"] in starts}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = {}
    for va in sorted(starts):
        frame = frames[va]
        end = frame["end"]
        raw = read_va(image, secs, va, end - va, True)
        w = windows[va]
        if not (w["component"] == "foundation" and w["end"] == end):
            raise AssertionError()
        if not (w["target_body_sha256"] == digest(raw)):
            raise AssertionError()
        source = w["source"]
        with open(source["path"], "rb") as stream:
            stream.seek(source["offset"])
            body = stream.read(len(raw))
        if not (source["body_sha256"] == digest(body) and body == raw):
            raise AssertionError()
        print(f"{va:#x}..{end:#x} FDE {frame['fde']:#x} {digest(raw)} equal")
        code = {i.address: i for i in md.disasm(raw, va)}
        if not (sum(i.size for i in code.values()) == len(raw)):
            raise AssertionError()
        bodies[va] = code

    def table(base, length):
        raw = read_va(image, secs, base, 4 * length)
        print(f"table {base:#x} {raw.hex()}")
        return tuple(base + disp for (disp,) in struct.iter_unpack("<i", raw))

    for host, base, expected in ((0x60BEDC0, 0x9786B4, APPLY),
                                 (0x60BA600, 0x978650, EMIT)):
        entries = table(base, len(expected))
        if not (entries == expected):
            raise AssertionError([hex(pc) for pc in entries])
        for kind, pc in enumerate(entries):
            print(f"kind {kind} entry {pc:#x}")
            calls = []
            for _ in range(11):
                insn = bodies[host][pc]
                show(insn)
                if insn.mnemonic == "call":
                    calls.append(insn.op_str)
                if insn.mnemonic == "jmp":
                    break
                pc += insn.size
            if host == 0x60BEDC0:
                if not (hex(PARSE[kind]) in calls):
                    raise AssertionError()

    for va in sorted(set(PARSE)):
        code = bodies[va]
        for insn in code.values():
            show(insn)
        if va in (0x61D1540, 0x61D18A0):
            # RIP-relative LEA at the suffix switch, followed by movsxd/add.
            lea = code[va + 0x106]
            if not (lea.bytes[:3] == b"\x48\x8d\x0d"):
                raise AssertionError()
            base = lea.address + lea.size + struct.unpack("<i", lea.bytes[3:])[0]
            for index, pc in enumerate(table(base, 46)):
                char = chr(ord("G") + index)
                shift = {"T": 40, "G": 30, "M": 20, "K": 10}.get(char.upper())
                if shift:
                    if not (code[pc].mnemonic == "shl"):
                        raise AssertionError()
                    if not (code[pc].op_str == f"r15, {shift:#x}"):
                        raise AssertionError()
                    print(f"{char} {pc:#x} shift {shift}")
                else:
                    if not (pc == va + 0x148):
                        raise AssertionError()

    for insn in bodies[0x5F06BB0].values():
        if insn.address < 0x5F06BE8:
            show(insn)
    fmt = ROW_FORMAT.encode("ascii") + b"\0"
    if not (read_va(image, secs, 0x96C040, len(fmt)) == fmt):
        raise AssertionError()
    print(f"0x96c040 {fmt!r}")
    for pc, insn in bodies[0x5EED6F0].items():
        if 0x5EEDAD0 <= pc <= 0x5EEDC20:
            show(insn)


if __name__ == "__main__":
    main()
