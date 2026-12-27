"""Static #115 instruction replay on synthetic nodes. Run from the repository root."""
import hashlib
import io
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

PACKET = Path(__file__).resolve().parent
BIN = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1562670, 0x1563a5c
ENTRY, BACK = 0x1562c2d, 0x1562d2c
HIT, GAP = 0x1562d8d, 0x1562e56
SLOT = 0x64dfb50
MASK = (1 << 64) - 1


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def decode(data):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    return {i.address: i for i in decoder.disasm(data, START)}


def extract():
    assert hashlib.sha256(BIN.read_bytes()).hexdigest() == SHA
    print("RE-001 #3906 node115", SHA)
    print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__,
          command("rustc", "+1.95.0", "-V"))
    with BIN.open("rb") as f:
        elf = ELFFile(f)
        s = elf.get_section_by_name(".eh_frame")
        frames = CallFrameInfo(io.BytesIO(s.data()), s.data_size, s["sh_addr"],
                               elf.get_dwarf_info().structs, for_eh_frame=True)
        hdr = frames._parse_entry_at(0x1051428 - s["sh_addr"]).header
        assert (hdr.initial_location, hdr.address_range) == (START, END - START)
        t = elf.get_section_by_name(".text")
        f.seek(t["sh_offset"] + START - t["sh_addr"])
        data = f.read(END - START)
    rel = [line for line in command("readelf", "-Wr", BIN).splitlines()
           if line.startswith(f"{SLOT:016x} ")]
    assert len(rel) == 1 and "R_X86_64_GLOB_DAT" in rel[0] and "memcmp@GLIBC_2.2.5" in rel[0]
    print(rel[0])
    code = decode(data)
    assert sum(i.size for i in code.values()) == END - START
    print(f"FDE 0x1051428 {START:#x}..{END:#x}", len(code), "instructions")
    assert code[0x1562c17].mnemonic == "call" and code[0x1562c17].operands[0].imm == 0x167ccb0
    assert code[0x1562c27].operands[0].imm == 0x1562d31
    assert code[BACK].mnemonic == "jmp" and code[BACK].operands[0].imm == 0x1562c61
    for pc, i in code.items():
        if 0x1562bf5 <= pc <= BACK or HIT <= pc <= 0x1562da7 or GAP <= pc <= 0x1562e64:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return data, code


def replay(code, height, query, keys, seen):
    # Synthetic disjoint address spaces. Only known-width initialized loads allowed.
    stack, node, src = 0x10000, 0x20000, 0x30000
    regs = dict(rsp=stack, r13=len(query), r14=src)
    mem = {(stack+0x170, 8): 99, (stack+0x118, 8): node,
           (stack+0x120, 8): height, (node+0x21a, 2): len(keys)}
    buf = {src: query.encode()}
    for j, key in enumerate(keys):
        ptr = 0x40000 + j*64
        buf[ptr] = key.encode()
        mem[node+16+j*24, 8] = ptr
        mem[node+24+j*24, 8] = len(key)
    for j in range(len(keys)+1):
        mem[node+0x220+j*8, 8] = 0x50000 + j*1024
    aliases = dict(eax="rax", al="rax", ecx="rcx", cl="rcx")

    def name(r):
        reg = ins.reg_name(r)
        return aliases.get(reg, reg)

    def addr(op):
        m = op.mem
        base = nxt if ins.reg_name(m.base) == "rip" else regs[name(m.base)] if m.base else 0
        return (base + (regs[name(m.index)] * m.scale if m.index else 0) + m.disp) & MASK

    def read(op):
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_MEM:
            return mem[addr(op), op.size]
        assert op.type == X86_OP_REG
        return regs[name(op.reg)] & ((1 << (8*op.size))-1)

    def write(op, v):
        v &= (1 << (8*op.size))-1
        if op.type == X86_OP_MEM:
            mem[addr(op), op.size] = v
        else:
            assert op.type == X86_OP_REG
            r = name(op.reg)
            if op.size == 1:
                # Upper RCX is dead until the next full-width definition.
                v |= regs.get(r, 0) & ~255
            regs[r] = v

    pc = ENTRY
    for _ in range(512):
        if pc == HIT:
            return f"match {regs['rbp']}"
        if pc == GAP:
            return f"gap {regs['rbp']}"
        ins = code[pc]
        seen.add(pc)
        nxt = pc + ins.size
        m, ops = ins.mnemonic, ins.operands
        if pc == BACK:
            edge = regs["rbp"]
            assert regs["rcx"] == 0x50000 + edge*1024
            return f"child {edge} {mem[stack+0x108, 8]}"
        a = ops[0] if ops else None
        if m in ("mov", "movabs", "movzx"):
            write(a, read(ops[1]))
        elif m == "lea":
            write(a, addr(ops[1]))
        elif m in ("test", "cmp", "sub", "add", "inc"):
            x, y = read(a), 1 if m == "inc" else read(ops[1])
            bits = a.size*8
            v = (x & y if m == "test" else x+y if m in ("add", "inc") else x-y)
            v &= (1 << bits)-1
            z, sign = v == 0, bool(v >> (bits-1))
            if m != "inc":
                carry = m in ("sub", "cmp") and x < y
            if m in ("sub", "add", "inc"):
                write(a, v)
        elif m in ("cmovb", "cmovne"):
            if (carry if m == "cmovb" else not z):
                write(a, read(ops[1]))
        elif m in ("sets", "setg"):
            # Both consume TEST (OF cleared).
            write(a, int(sign if m == "sets" else not sign and not z))
        elif m in ("je", "jne", "jb", "jmp"):
            if {"je": z, "jne": not z, "jb": carry, "jmp": True}[m]:
                nxt = read(a)
        elif m == "call":
            assert addr(a) == SLOT
            left, right, n = buf[regs["rdi"]], buf[regs["rsi"]], regs["rdx"]
            assert n <= len(left) and n <= len(right)
            diff = next((x-y for x, y in zip(left[:n], right[:n]) if x != y), 0)
            for r in ("rcx", "rdx", "rsi", "rdi"):
                regs.pop(r, None)
            regs["rax"] = diff & 0xffffffff
        elif m == "cdqe":
            x = regs["rax"] & 0xffffffff
            regs["rax"] = (x - ((x >> 31) << 32)) & MASK
        elif m == "nop" or (m == "xchg" and ins.op_str == "ax, ax"):
            pass
        else:
            raise ValueError((hex(pc), m))
        pc = nxt
    raise ValueError("step limit")


EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '3.12.3 capstone 5.0.7 pyelftools 0.32 rustc 1.95.0 (59807616e 2026-04-14)', '00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT      0000000000000000 memcmp@GLIBC_2.2.5 + 0', 'FDE 0x1051428 0x1562670..0x1563a5c 928 instructions', '1562bf5 4983fd0f cmp r13, 0xf', '1562bf9 0f8732010000 ja 0x1562d31', '1562bff 488b842478010000 mov rax, qword ptr [rsp + 0x178]', '1562c07 4989c6 mov r14, rax', '1562c0a 4889442410 mov qword ptr [rsp + 0x10], rax', '1562c0f 4c896c2418 mov qword ptr [rsp + 0x18], r13', '1562c14 4c89ff mov rdi, r15', '1562c17 e894a01100 call 0x167ccb0', '1562c1c 48837c241800 cmp qword ptr [rsp + 0x18], 0', '1562c22 0f94c1 sete cl', '1562c25 84c1 test cl, al', '1562c27 0f8404010000 je 0x1562d31', '1562c2d 488b842470010000 mov rax, qword ptr [rsp + 0x170]', '1562c35 488b8c2418010000 mov rcx, qword ptr [rsp + 0x118]', '1562c3d 4885c9 test rcx, rcx', '1562c40 0f84a9010000 je 0x1562def', '1562c46 4889842490010000 mov qword ptr [rsp + 0x190], rax', '1562c4e 488b842420010000 mov rax, qword ptr [rsp + 0x120]', '1562c56 4889842408010000 mov qword ptr [rsp + 0x108], rax', '1562c5e 4c89f7 mov rdi, r14', '1562c61 488d4108 lea rax, [rcx + 8]', '1562c65 48898c2438010000 mov qword ptr [rsp + 0x138], rcx', '1562c6d 0fb7891a020000 movzx ecx, word ptr [rcx + 0x21a]', '1562c74 48898c2410020000 mov qword ptr [rsp + 0x210], rcx', '1562c7c 8d0ccd00000000 lea ecx, [rcx*8]', '1562c83 4c8d3c49 lea r15, [rcx + rcx*2]', '1562c87 48c7c5ffffffff mov rbp, 0xffffffffffffffff', '1562c8e 6690 nop', '1562c90 4d85ff test r15, r15', '1562c93 745b je 0x1562cf0', '1562c95 488d5818 lea rbx, [rax + 0x18]', '1562c99 488b7008 mov rsi, qword ptr [rax + 8]', '1562c9d 488b5010 mov rdx, qword ptr [rax + 0x10]', '1562ca1 4d89ec mov r12, r13', '1562ca4 4929d4 sub r12, rdx', '1562ca7 490f42d5 cmovb rdx, r13', '1562cab 4c89f7 mov rdi, r14', '1562cae ff159ccef704 call qword ptr [rip + 0x4f7ce9c]', '1562cb4 4c89f7 mov rdi, r14', '1562cb7 4898 cdqe', '1562cb9 85c0 test eax, eax', '1562cbb 4c0f45e0 cmovne r12, rax', '1562cbf 4d85e4 test r12, r12', '1562cc2 0f98c0 sets al', '1562cc5 0f9fc1 setg cl', '1562cc8 28c1 sub cl, al', '1562cca 48ffc5 inc rbp', '1562ccd 4983c7e8 add r15, -0x18', '1562cd1 4889d8 mov rax, rbx', '1562cd4 80f901 cmp cl, 1', '1562cd7 74b7 je 0x1562c90', '1562cd9 0fb6c1 movzx eax, cl', '1562cdc 85c0 test eax, eax', '1562cde 7518 jne 0x1562cf8', '1562ce0 e9a8000000 jmp 0x1562d8d', '1562ce5 66662e0f1f840000000000 nop word ptr cs:[rax + rax]', '1562cf0 488bac2410020000 mov rbp, qword ptr [rsp + 0x210]', '1562cf8 49bc0000000000000080 movabs r12, 0x8000000000000000', '1562d02 488b8c2438010000 mov rcx, qword ptr [rsp + 0x138]', '1562d0a 488b842408010000 mov rax, qword ptr [rsp + 0x108]', '1562d12 4883e801 sub rax, 1', '1562d16 0f823a010000 jb 0x1562e56', '1562d1c 4889842408010000 mov qword ptr [rsp + 0x108], rax', '1562d24 488b8ce920020000 mov rcx, qword ptr [rcx + rbp*8 + 0x220]', '1562d2c e930ffffff jmp 0x1562c61', '1562d8d 488b9c2438010000 mov rbx, qword ptr [rsp + 0x138]', '1562d95 48895c2458 mov qword ptr [rsp + 0x58], rbx', '1562d9a 488b842408010000 mov rax, qword ptr [rsp + 0x108]', '1562da2 4889442460 mov qword ptr [rsp + 0x60], rax', '1562da7 48896c2468 mov qword ptr [rsp + 0x68], rbp', '1562e56 48894c2470 mov qword ptr [rsp + 0x70], rcx', '1562e5b 48c744247800000000 mov qword ptr [rsp + 0x78], 0', '1562e64 4889ac2480000000 mov qword ptr [rsp + 0x80], rbp', 'visited 52 padding skipped 0x1562ce5', 'Rust matches 1188 fe08a7fe08a43dde9c8fe9a33791a2ace1c46e087618cf3614b533dc22a1d365', "match 332 example (18446744073709551615, '10.0.0.2', ('10.0.0.0', '10.0.0.1', '10.0.0.10', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8', '10.0.0.9')) match 3", "gap 214 example (0, '255.255.255.25', ('10.0.0.0', '10.0.0.1', '10.0.0.10', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8', '10.0.0.9')) gap 11", "child 642 example (18446744073709551615, '255.255.255.25', ('10.0.0.0', '10.0.0.1', '10.0.0.10', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8', '10.0.0.9')) child 11 18446744073709551614", "0x1562cde jne->je mismatches 820 first ((0, '10.0.0.1', ('10.0.0.1',)), 'match 0', 'gap 0')"]

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
        raise AssertionError('offline.txt exact mismatch')
    data, code = extract()
    pool = sorted(["10.0.0.1", "10.0.0.10", "10.0.0.100", "2.0.0.1", "255.255.255.255"])
    queries = pool + ["0.0.0.0", "10.0.0.2", "9.0.0.1", "255.255.255.25"]
    nodes = [k for n in range(6) for k in itertools.combinations(pool, n)]
    nodes.append(tuple(sorted(f"10.0.0.{i}" for i in range(11))))
    cases = list(itertools.product([0, 1, 2, MASK], queries, nodes))
    stdin = "".join("\t".join([str(h), q, *k])+"\n" for h, q, k in cases)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp)/"libnode115_host_ip_gates.rlib"
        exe = Path(tmp)/"driver"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        command(*rust, "--crate-name=node115_host_ip_gates", "--crate-type=rlib",
                "src/node115-host-ip-gates/lib.rs", "-o", lib)
        command(*rust, PACKET/"driver.rs", "--extern", f"node115_host_ip_gates={lib}", "-o", exe)
        actual = command(exe, input=stdin).splitlines()
    seen = set()
    expected = [replay(code, *case, seen) for case in cases]
    assert len(actual) == len(expected)
    for case, x, y in zip(cases, expected, actual):
        assert x == y, (case, x, y)
    missed = {pc for pc in code if ENTRY <= pc <= BACK} - seen
    assert missed == {0x1562ce5}, missed
    print("visited", len(seen), "padding skipped 0x1562ce5")
    print("Rust matches", len(actual), hashlib.sha256("\n".join(actual).encode()).hexdigest())
    for tag in ["match", "gap", "child"]:
        rows = [i for i, x in enumerate(actual) if x.startswith(tag)]
        print(tag, len(rows), "example", cases[rows[-1]], actual[rows[-1]])
    # Corrupt the equal-vs-less split in a private copy, preserving the branch offset.
    bad = bytearray(data)
    pos = 0x1562cde - START
    assert bad[pos:pos+2] == b"\x75\x18"
    bad[pos] = 0x74
    mutant = decode(bytes(bad))
    failures = [(case, x, y) for case, x in zip(cases, actual)
                if (y := replay(mutant, *case, set())) != x]
    assert failures
    print("0x1562cde jne->je mismatches", len(failures), "first", failures[0])


if __name__ == "__main__":
    main()
