"""Run from repository root. Static ELF reads only."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITER = 0x2eabb50
CALLER = 0x2408af0
SLOT = 0x64e4d08
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(body, start):
    if not body:
        raise ValueError("decode requires a non-empty body")
    ins = {i.address: i for i in md.disasm(body, start)}
    check(sum(i.size for i in ins.values()) == len(body), "partial decode")
    return ins


def rip(i):
    op = i.operands[-1]
    check(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, "RIP operand")
    return i.address + i.size + op.mem.disp


def check_edges(body):
    ins = decode(body, WRITER)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in ins, "branch outside decoded instruction starts")
    for va, expected in [
        (0x2eabb51, "lea rax, [rcx*2 + 1]"),
        (0x2eabb59, "cmp rsi, rax"),
        (0x2eabb5c, "jbe 0x2eabc84"),
        (0x2eabb62, "mov word ptr [rdi], 0x7830"),
        (0x2eabb67, "test rcx, rcx"),
        (0x2eabb6a, "je 0x2eabcbd"),
        (0x2eabb70, "movzx r9d, byte ptr [rdx]"),
        (0x2eabc92, "mov esi, 0x2f"),
        (0x2eabcc4, "xor edi, edi"),
        (0x2eabcc6, "xor esi, esi"),
    ]:
        i = ins[va]
        check(i.mnemonic + " " + i.op_str == expected, expected)
    return ins


def main():
    check(sha256(NODE.read_bytes()).hexdigest() == SHA, "wrong node")
    print("RE-005 #3912 node #115", SHA, "capstone", cs.__version__)
    # Read actual unwind records independently of the cached index.
    ranges = {CALLER: 0x2408f76, WRITER: 0x2eabcde}
    seen = {}
    with subprocess.Popen(["readelf", "-wf", NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if " FDE " in line:
                m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
                if m and int(m[1], 16) in ranges:
                    print(line.strip())
                    seen[int(m[1], 16)] = int(m[2], 16)
        check(proc.wait() == 0 and seen == ranges, "FDE mismatch")

    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        code = elf.get_section_by_name(".text")
        base, data = code["sh_addr"], code.data()
        ro = elf.get_section_by_name(".rodata")
        literals = ro.data()
        slots = {a: v for a, k, v in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data())
            if k == 8 and a in {SLOT, 0x64df730, 0x64df620}}
    check(slots == {SLOT: WRITER, 0x64df730: 0x1680e60, 0x64df620: 0x1680cbf}, "relative slots")
    print("RELATIVE", sorted((hex(k), hex(v)) for k, v in slots.items()))
    body = data[WRITER-base:ranges[WRITER]-base]
    ins = check_edges(body)
    at = rip(ins[0x2eabc84]) - ro["sh_addr"]
    msg = literals[at:at+47]
    check(msg == b"assertion failed: v.len() > 1 + bytes.len() * 2", "assertion literal")
    print(hex(at+ro["sh_addr"]), msg)
    for va, slot in [(0x2eabc97, 0x64df730), (0x2eabcc8, 0x64df620)]:
        check(ins[va].mnemonic == "call" and rip(ins[va]) == slot, "panic call")

    records = json.loads((Path(__file__).resolve().parent.parent /
                          "RE-010-alt-action-serializers/comparison.json").read_text())["records"]
    sites = {}
    owners = set()
    for row in records:
        offsets = [r["offset"] for r, ref in zip(row["relocations"], row["refers"], strict=True)
                   if ref == ["symbol", "_ZN36node115_alt_trading_action_serialize3hex10to_hex_raw"]]
        if not offsets:
            continue
        start = row["start"]
        owners.add(start)
        block = decode(data[start-base:row["end"]-base], start)
        if start == CALLER:
            check("TokenDelegateAction" in row["symbol"], "caller")
            ins.update(block)
        for off in offsets:
            i, = [i for i in block.values() if i.disp_size == 4 and i.address+i.disp_offset == start+off]
            check(rip(i) == SLOT, "redirected reference")
            sites[i.address] = i.mnemonic
    print(len(owners), "records", Counter(sites.values()))
    check(len(owners) == 223 and Counter(sites.values()) == {"mov": 16, "call": 240}, "xref census")
    check(sites[0x2408d15] == "call" and ins[0x2408d08].op_str == "esi, 0x2a"
          and ins[0x2408d0d].op_str == "ecx, 0x14", "20-byte call")
    for lo, hi in [(0x2408d05, 0x2408d1b), (WRITER, 0x2eabb89),
                   (0x2eabc84, 0x2eabc9d), (0x2eabcbd, 0x2eabcce)]:
        while lo < hi:
            i = ins[lo]
            print(hex(lo), i.bytes.hex(), i.mnemonic, i.op_str)
            lo += i.size
    damaged = bytearray(body)
    damaged[0x2eabb5d-WRITER] = 0x82  # jbe -> jb, equality now falls through
    try:
        check_edges(bytes(damaged))
    except ValueError as err:
        check(str(err) == "jbe 0x2eabc84", "unexpected control failure")
        print("Rejected mutated jb, expected", err)
    else:
        raise ValueError("accepted corrupt guard")


if __name__ == "__main__":
    main()
