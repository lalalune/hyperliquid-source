"""Read the pinned Linux node without executing it. Run from the repository root."""
import csv
import hashlib
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447"
KEY = 0x421a9d0
VISITORS = (
    (0x374d8a0, 0x374dbeb, 0x374d960, 0x374da6d, 0x20, "r12"),
    (0x37502a0, 0x37505aa, 0x375034f, 0x375044b, 0x28, "r13"),
)
# Each displacement resolves to one dynamic relocation in the original node.
SLOTS = {
    0x421aa05: (0x64e08f8, 8, 0x5c56b60),
    0x421aa38: (0x64df498, 8, 0x141e264),
    0x421aa43: (0x64df480, 8, 0x6355830),
    0x421aa5a: (0x64df508, (7 << 32) | 6, 0),
    0x421aa89: (0x64df520, 8, 0x1681da0),
    0x421aa97: (0x64df498, 8, 0x141e264),
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def describe(blob, fdes, edits=None):
    sec = {s["name"]: s for s in sections(blob)}
    code = {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for start, limit in [(KEY, 0x421aa9d)] + [v[:2] for v in VISITORS]:
        require(fdes[start] == limit, "wrong FDE")
        text = sec[".text"]
        off = text["offset"] + start - text["address"]
        raw = bytearray(blob[off:off + limit - start])
        for addr in edits or ():
            if start <= addr < limit:
                raw[addr - start] ^= 1
        part = list(decoder.disasm(raw, start))
        require(sum(i.size for i in part) == len(raw), "decode")
        code.update((i.address, i) for i in part)
    rows = []

    def block(start, end):
        while start < end:
            i = code[start]
            rows.append(f"{start:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            start += i.size
        require(start == end, "block end")

    def expect(addr, expected):
        i = code[addr]
        require(i.mnemonic + " " + i.op_str == expected, hex(addr))

    block(KEY, 0x421aa9d)
    expect(0x421aa0b, "cmp dword ptr [rsp], 2")
    expect(0x421aa14, "jne 0x421aa29")
    expect(0x421aa1a, "movabs rax, 0x8000000000000000")
    expect(0x421aa31, "jns 0x421aa3e")
    expect(0x421aa3e, "je 0x421aa62")
    expect(0x421aa4c, "je 0x421aa8f")
    expect(0x421aa51, "mov rdi, rax")
    expect(0x421aa54, "mov rsi, r15")
    expect(0x421aa57, "mov rdx, r14")
    expect(0x421aa62, "mov r12d, 1")
    expect(0x421aa68, "mov qword ptr [rbx], r14")
    expect(0x421aa6b, "mov qword ptr [rbx + 8], r12")
    expect(0x421aa6f, "mov qword ptr [rbx + 0x10], r14")
    rela = sec[".rela.dyn"]
    wanted = {row[0] for row in SLOTS.values()}
    records = [row for row in struct.iter_unpack(
        "<QQq", memoryview(blob)[rela["offset"]:rela["offset"] + rela["size"]])
        if row[0] in wanted]
    for addr, row in SLOTS.items():
        i = code[addr]
        require(i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip + "), "call")
        slot = addr + i.size + i.operands[0].mem.disp
        require([r for r in records if r[0] == slot] == [row], "slot")
        rows.append(f"{addr:#x} slot {slot:#x} info {row[1]:#x} addend {row[2]:#x}")
    sym = sec[".dynsym"]
    require(sym["size"] >= 8 * 24 and sym["size"] % 24 == 0, "symbols")
    name, _, _, index = struct.unpack_from("<IBBH", blob, sym["offset"] + 7 * 24)
    pos = sec[".dynstr"]["offset"] + name
    require(index == 0 and blob[pos:pos + 7] == b"memcpy\0", "import")
    rows.append("undefined symbol 7 memcpy")
    for fn, _, call, error, slot, reg in VISITORS:
        branch, loop = ((0x374d8f0, 0x374d92d) if slot == 0x20 else (0x37502e8, 0x3750312))
        expect(branch, f"jmp {loop:#x}")
        expect(loop + 13, "call 0x3f479f0")
        block(fn, branch + code[branch].size)
        block(loop, call + 26)
        block(error, error + (0x15 if slot == 0x20 else 0x18))
        expect(call - 6, "mov rdi, " + reg)
        expect(call, "call 0x421a9d0")
        expect(call + 5, f"mov r15, qword ptr [rsp + {slot:#x}]")
        expect(call + 10, f"mov r14, qword ptr [rsp + {slot + 8:#x}]")
        expect(call + 15, "cmp r15, qword ptr [rsp + 0x48]")
        expect(call + 20, f"je {error:#x}")
    return "\n".join(rows)


def main():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    index = Path("work/index/node-115-fde.tsv").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == NODE, "node digest")
    require(hashlib.sha256(index).hexdigest() == FDE, "index digest")
    fdes = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(index.decode().splitlines(), delimiter="\t")
            if r["section"] == ".text"}
    print(describe(blob, fdes))
    for addr in (0x421aa0e, 0x421aa3f, 0x421aa55, 0x421aa5c, 0x421aa63,
                 0x374d976, 0x3750365):
        try:
            describe(blob, fdes, [addr])
        except ValueError:
            print(f"rejected bit 0 flip at {addr:#x}")
        else:
            raise ValueError(f"accepted mutation at {addr:#x}")


if __name__ == "__main__":
    main()
