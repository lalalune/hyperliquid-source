"""Offline static comparison of the chain acceptance language to the real crate."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone
from capstone.x86 import X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x564df90
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def body(elf, fde, start, end):
    # #115 .eh_frame uses a signed PC-relative initial location and udata-sized range.
    size, back, delta, length = struct.unpack_from("<IIiI", elf, fde)
    require(fde + 4 - back == 0x103d604 and size >= 12, "CIE")
    require(elf[0x103d61c] == 0x1b, "CIE pcrel sdata4")
    require((fde + 8 + delta, length) == (start, end-start), "FDE extent")
    code = elf[start-0x1000:end-0x1000]
    ins = {i.address: i for i in MD.disasm(code, start)}
    require(sum(i.size for i in ins.values()) == length, "decode")
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {length} bytes")
    return ins


def ref(i):
    m = i.operands[1].mem
    require(m.base == X86_REG_RIP, "expected RIP-relative operand")
    return i.address + i.size + m.disp


def registration(elf, ins):
    label = ref(ins[0x564d9a0])
    require(elf[label:label+5] == b"chain" and
            ins[0x564d9af].operands[1].imm == 5, "argument label")
    table = ref(ins[0x564da2c])
    require(table == ref(ins[0x564def1]) == 0x64aac08, "table")
    for addr in (0x564da33, 0x564def8):
        require(ins[addr].op_str == "qword ptr [rsp + 0x118], rax", "table store")
    slots = [offset for offset, info, value in struct.iter_unpack(
        "<QQq", elf[0x6be8:0x6be8+0x163cc8]) if info == 8 and value == START]
    require(slots == [table+32, table+40], "callback relocations")
    print(f"chain@{label:#x} table={table:#x} R_X86_64_RELATIVE", *map(hex, slots))


def language(code):
    ins = {i.address: i for i in MD.disasm(code, START)}
    fail, success = 0x564e00f, 0x564e09d
    for addr, op, target in [
        (0x564dfab, "je", 0x564dfca), (0x564dfb1, "jne", fail),
        (0x564dfc3, "jne", fail), (0x564dfc5, "jmp", success),
        (0x564dfdb, "je", success), (0x564dff2, "je", success),
        (0x564e009, "je", success),
    ]:
        i = ins[addr]
        require(i.mnemonic == op and i.operands[0].imm == target, "branch")
    require(ins[0x564dfa7].op_str == "rax, 7" and
            ins[0x564dfad].op_str == "rax, 5", "length split")
    words = []
    for addr in (0x564dfb3, 0x564dfca, 0x564dfe1, 0x564dff8):
        group = []
        for _ in range(5):
            i = ins[addr]
            group.append(i)
            addr += i.size
        a, b, c, d, e = group
        require(a.mnemonic == "mov" and b.mnemonic == "xor" and
                b.op_str == "eax, dword ptr [rbx]" and
                e.mnemonic == "or" and e.op_str == "ecx, eax", "comparison")
        first = a.operands[1].imm.to_bytes(4, "little")
        if not words:
            require(c.mnemonic == "movzx" and c.op_str == "ecx, byte ptr [rbx + 4]"
                    and d.mnemonic == "xor", "fifth byte")
            words.append(first + bytes([d.operands[1].imm]))
        else:
            require(c.mnemonic == "mov" and d.mnemonic == "xor" and
                    d.op_str == "ecx, dword ptr [rbx + 3]", "second load")
            last = c.operands[1].imm.to_bytes(4, "little")
            require(first[3] == last[0], "inconsistent overlap")
            words.append(first + last[1:])
    return words


def compare(words, error):
    cases = [b"", *words]
    for word in words:
        cases.extend([word[:-1], word+b"\0", b" "+word, word.lower()])
        for n, old in enumerate(word):
            cases.extend(word[:n]+bytes([v])+word[n+1:] for v in range(256) if v != old)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as out:
        dest = Path(out)
        sp.run(["cargo", "+1.95.0", "build", "--quiet", "--offline", "--locked",
                "-j2", "--target-dir", out, "--manifest-path",
                ROOT/"src/node115-cli-validators/Cargo.toml"], check=True)
        sp.run(["rustc", "+1.95.0", "--edition=2021", HERE/"probe.rs",
                "--extern", f"node115_cli_validators={out}/debug/libnode115_cli_validators.rlib",
                "-L", f"dependency={out}/debug/deps", "-o", dest/"probe"], check=True)
        data = b"".join(bytes([len(x)])+x for x in cases)
        rows = sp.check_output([dest/"probe"], input=data).splitlines()
    require(len(rows) == len(cases), "row count")
    for x, row in zip(cases, rows):
        require(row == (b"OK" if x in words else error), f"{x!r}: {row!r}")
    print(f"Rust {len(rows)} cases, {rows.count(b'OK')} accepted, 0 mismatches")


def main():
    elf = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(elf).hexdigest() == SHA, "wrong target")
    print("RE-012 #3927 node #115", SHA, "capstone", capstone.__version__)
    caller = body(elf, 0x13677d8, 0x564d700, 0x564df8c)
    registration(elf, caller)
    ins = body(elf, 0x136782c, START, 0x564e0e9)
    for i in list(caller.values()) + list(ins.values()):
        if i.address in (0x564d9a0, 0x564d9a7, 0x564d9af, 0x564da2c, 0x564da33,
                         0x564def1, 0x564def8, 0x564e09d, 0x564e0a7) or (
                0x564df9f <= i.address < 0x564e00f or 0x564e050 <= i.address <= 0x564e070):
            print(f"{i.address:x} {i.mnemonic} {i.op_str}")
    code = bytearray(elf[START-0x1000:0x564e0e9-0x1000])
    words = language(code)
    high, low = ref(ins[0x564e050]), ref(ins[0x564e05c])
    offset = ins[0x564e057].operands[0].mem.disp
    require(high-low == offset == 10 and ins[0x564e067].operands[1].imm == 26, "copies")
    error = elf[low:low+offset] + elf[high:high+16]
    print(words, hex(low), hex(high), error)
    code[0x564dfd2-START] ^= 1
    try:
        language(code)
    except ValueError as exc:
        require(str(exc) == "inconsistent overlap", "unexpected failure")
        print("0x564dfd2 xor 1 rejected:", exc)
    else:
        raise ValueError("corrupt comparison accepted")
    compare(words, error)


if __name__ == "__main__":
    main()
