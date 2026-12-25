"""Static Linux x86-64 checks of the four differing source coordinates. MIT."""
import csv
import hashlib
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64


# Entry, predecessor sequence, panic block, Location, helper, message reference.
# The source assignments are in sorted (path, line, column) order.
SITES = [
    ("alloy-rpc-types-eth", 0, 0x26e6df0, 0x26e90ac, "4983fc040f8451070000",
     0x26e9807, 0x6437298, 0x1680cbf, 0x1680cef, b" index out of bounds: the len is "),
    ("alloy-rpc-types-eth", 1, 0x16ef450, 0x16ef579, "4901c44983d500727a",
     0x16ef5fc, 0x640b6e0, 0x1681da0, 0x1681da7, b"attempt to add with overflow"),
    ("arrayvec", 0, 0x5c43040, 0x5c433fb, "4183fb200f87df010000",
     0x5c435e4, 0x64c13c8, 0x1681e40, 0x1681e47, b"attempt to subtract with overflow"),
    ("socket2", 0, 0x5ce0090, 0x5ce009c, "85f67871",
     0x5ce0111, 0x64c6fc0, 0x1680e60, 0x5ce0111, b"assertion failed: fd >= 0"),
]


def need(cond, msg):
    if not cond:
        raise ValueError(msg)


def fdes(want):
    with open("work/index/node-115-fde.tsv") as f:
        return {int(r["start_va"], 16): (int(r["end_va"], 16), int(r["fde_va"], 16))
                for r in csv.DictReader(f, delimiter="\t") if int(r["start_va"], 16) in want}


def decode(elf, frames, entry):
    end, fde = frames[entry]
    pc, size = struct.unpack("<iI", elf.read(fde+8, 8))
    need(fde+8+pc == entry and size == end-entry, "FDE extent")
    data = elf.read(entry, size)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = {i.address: i for i in md.disasm(data, entry)}
    need(sum(i.size for i in ops.values()) == size, "partial decode")
    print("FDE", hex(entry), hex(end), hex(fde), hashlib.sha256(data).hexdigest())
    return ops


def rip(i):
    need(i.disp_size == 4 and "rip" in i.op_str, "no RIP displacement")
    return i.address + i.size + i.disp


def verify_sites(elf, rel, pos):
    frames = fdes({r[i] for r in SITES for i in (2, 7)})
    for n, idx, entry, pred, code, block, loc, helper, site, msg in SITES:
        ins = decode(elf, frames, entry)
        callee = decode(elf, frames, helper)
        raw = bytes.fromhex(code)
        need(elf.read(pred, len(raw)) == raw and pred in ins, "condition")
        cond, = [i for i in ins.values() if i.address+i.size == pred+len(raw)]
        need(cond.mnemonic.startswith("j") and cond.operands[0].imm == block, "branch target")
        call = next(i for i in ins.values() if i.address >= block and i.mnemonic == "call")
        need(call.bytes[:2] == b"\xff\x15" and rel[rip(call)] == (8, "", helper), "helper slot")
        lea = block + (7 if n == "socket2" else 0)
        need(ins[lea].mnemonic == "lea" and rip(ins[lea]) == loc, "Location target")
        ptr, length, line, col = struct.unpack("<QQII", elf.read(loc, 24))
        kind, _, path = rel[loc]
        file, ln, c = sorted(pos[n])[idx]
        need(kind == 8 and not ptr and (line, col) == (ln, c)
             and elf.read(path, length).endswith(f"/z_vendor/{n}/{file}".encode()), "Location data")
        if n == "socket2":
            need(ins[lea+7].bytes == bytes.fromhex("be19000000"), "assertion length")
        if n == "alloy-rpc-types-eth" and idx == 0:
            need(elf.read(lea+7, 10) == bytes.fromhex("bf04000000be04000000"), "index and bound")
        ref = (ins if site == block else callee)[site]
        need(ref.mnemonic == "lea" and elf.read(rip(ref), len(msg)) == msg, "panic text")
        print(n, file, ln, c, "pred", hex(pred), code, "block", hex(block),
              elf.read(block, call.address+call.size-block).hex(), "location", hex(loc),
              "slot", hex(rip(call)), "message", hex(site), ref.bytes.hex(), hex(rip(ref)), msg)
