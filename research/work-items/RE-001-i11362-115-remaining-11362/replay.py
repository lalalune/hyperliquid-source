"""RE-001 #11362. Read only the pinned ELF and catalogue, never load the node."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

import capstone as cs

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x156f680
CALLER = 0x15a3b90
root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def check(value, reason):
    if not value:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def body(start, end):
    return elf[start - 4096:end - 4096]


def decode(start, end, record):
    # The pinned .eh_frame header uses datarel sdata4 pairs.
    hdr = 0xb9ea40
    check(struct.unpack_from("<ii", elf, record) == (start - hdr, record_fde[start] - hdr),
          "unwind index")
    fde = record_fde[start]
    delta, size = struct.unpack_from("<iI", elf, fde + 8)
    check(fde + 8 + delta == start and size == end - start, "FDE range")
    data = body(start, end)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} sha256 {digest(data)}", flush=True)
    instructions = {i.address: i for i in decoder.disasm(data, start)}
    check(sum(i.size for i in instructions.values()) == size, "short decode")
    return instructions


def expect(addr, text):
    i = code[addr]
    check(i.mnemonic + " " + i.op_str == text, hex(addr))


def rip(addr, slot):
    i = code[addr]
    check(i.operands[-1].mem.base == cs.x86.X86_REG_RIP and
          i.address + i.size + i.disp == slot, "RIP operand")


def copies(begin, end, source, base, dest):
    # Track each 16-byte lane through the straight-line copy, including reuses.
    regs, stores = {}, {}
    pc = begin
    while pc < end:
        i = code[pc]
        pc += i.size
        if i.address == 0x1570686:
            expect(i.address, "mov rax, qword ptr [rsp + 0x70]")
            continue
        check(i.mnemonic in ("movups", "movaps", "movdqu"), "copy opcode")
        left, right = i.operands
        if left.type == cs.CS_OP_REG:
            check(right.type == cs.CS_OP_MEM and right.mem.base == cs.x86.X86_REG_RSP
                  and not right.mem.index, "stack load")
            regs[left.reg] = right.mem.disp - source
        else:
            check(left.type == cs.CS_OP_MEM and left.mem.base == base
                  and not left.mem.index and right.type == cs.CS_OP_REG, "copy store")
            stores[left.mem.disp - dest] = regs[right.reg]
    check(pc == end and stores == {n: n for n in range(0, 112, 16)}, "lane map")
    print(f"{begin:#x} rsp+{source:#x} -> {decoder.reg_name(base)}+{dest:#x} 7/7 lanes", flush=True)


def binding(slot, target, symbol):
    check(rel.get(slot) == target, "relocation")
    key = f'"target":"node115","start":{target},'.encode()
    pos = catalogue.find(key)
    check(pos >= 0, "catalogue start")
    row = json.loads(catalogue[catalogue.rfind(b'{"id":', 0, pos):catalogue.find(b'}', pos)+1])
    check(symbol in row["label"] and row["relocation_qualified"] and
          digest(body(target, row["end"])) == row["target_body_sha256"], "helper identity")
    print(f"{slot:#x} -> {target:#x}", row["id"], row["target_body_sha256"], row["label"], flush=True)


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        if str(e) != reason:
            raise
        print("rejected", reason, flush=True)
        return
    raise ValueError("control accepted")


with (root / "artifacts/node/115/hl-node").open("rb") as node, (
        root / "research/catalogue/byte-coverage.json").open("rb") as index:
    elf = mmap.mmap(node.fileno(), 0, access=mmap.ACCESS_READ)
    catalogue = mmap.mmap(index.fileno(), 0, access=mmap.ACCESS_READ)
    check(digest(elf) == SHA, "node digest")
    print("RE-001 #11362 node115", SHA, flush=True)
    check(catalogue.find(f'"start":{START},'.encode()) == -1, "recheck registration")
    print("before: no catalogue start", hex(START), flush=True)
    record_fde = {START: 0x10525d8, CALLER: 0x105530c}
    code = decode(START, 0x15709e9, 0xba43ec) | decode(CALLER, 0x15a6509, 0xba4c84)
    rel = {addr: addend for addr, kind, addend in
           struct.iter_unpack("<QQq", memoryview(elf)[0x6be8:0x6be8+0x163cc8]) if kind == 8}
    for lo, hi in [(0x156f691, 0x156f6ae), (0x15704e4, 0x157051b),
                   (0x15705ec, 0x157063e), (0x157066b, 0x15706de),
                   (0x15a4a8a, 0x15a4c17)]:
        while lo < hi:
            i = code[lo]
            print(f"{lo:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}", flush=True)
            lo += i.size
        check(lo == hi, "instruction boundary")

    expect(0x15a4ab4, "call 0x156f680")
    expect(0x156f6a9, "mov qword ptr [rsp + 0x70], rdi")
    expect(0x15705f4, "lea rdi, [rsp + 0x88]")
    expect(0x15705ec, "lea rsi, [rsp + 0xc8]")
    rip(0x15705fc, 0x64e1300)
    binding(0x64e1300, 0x474cec0, "RollingFileAppender10get_writer")
    expect(0x1570606, "jne 0x157066b")
    expect(0x1570639, "call 0x156aec0")
    expect(0x15a4ac0, "cmp qword ptr [rsp + 0x20], rbp")
    expect(0x15a4b29, "mov edi, 0x70")
    copies(0x157067e, 0x15706de, 0x88, cs.x86.X86_REG_RAX, 0)
    copies(0x15a4acb, 0x15a4b29, 0x20, cs.x86.X86_REG_RSP, 0xc0)
    copies(0x15a4b3c, 0x15a4b8f, 0xc0, cs.x86.X86_REG_RAX, 0)
    expect(0x15a4b39, "mov r15, rax")
    rip(0x15a4b8f, 0x63ffc70)
    expect(0x15a4c10, "mov qword ptr [rax], r15")
    expect(0x15a4c13, "mov qword ptr [rax + 8], rbx")
    check(struct.unpack_from("<QQ", elf, 0x63ffc78 - 0x2000) == (112, 8), "layout")
    binding(0x63ffc88, 0x474d260, "RollingFileAppender")
    binding(0x63ffc90, 0x474d4c0, "RollingFileAppender")
    print("after: get_writer receiver -> 112-byte output -> RollingFileAppender pair", flush=True)
    reject("FDE range", decode, START, 0x15709e8, 0xba43ec)
    reject("lane map", copies, 0x157067e, 0x15706de, 0x90, cs.x86.X86_REG_RAX, 0)
    reject("RIP operand", rip, 0x15a4b8f, 0x63ffc28)
    reject("relocation", binding, 0x63ffc90, 0x474d260, "RollingFileAppender")
