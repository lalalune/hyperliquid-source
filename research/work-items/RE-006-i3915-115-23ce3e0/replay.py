"""RE-006 #3915. Run from repository root. Static objects only."""
import hashlib
import itertools
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-006-i3915-unlinks")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x23ce3e0, 0x23d05fa
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def decode(data, base):
    rows = {i.address: i for i in decoder.disasm(data, base)}
    require(sum(i.size for i in rows.values()) == len(data), "partial decode")
    return rows


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def check(rows, expected):
    for pc, text in expected.items():
        i = rows[pc]
        require(asm(i) == text, hex(pc))
        print(hex(pc), i.bytes.hex(), text)


def reaches(rows, start, end, blocked=None):
    todo, seen = [start], {blocked}
    while todo:
        pc = todo.pop()
        if pc in seen or pc == END:
            continue
        if pc == end:
            return True
        seen.add(pc)
        i = rows[pc]
        if i.mnemonic in ("ret", "ud2"):
            continue
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
            todo.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            todo.append(pc + i.size)
    return False


def stack_access(rows, lo, hi, byte):
    return [pc for pc, i in rows.items() if lo <= pc <= hi and any(
        o.type == cs.CS_OP_MEM and i.reg_name(o.mem.base) == "rsp"
        and o.mem.disp <= byte < o.mem.disp + o.size for o in i.operands)]


def target():
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == NODE, "node")
        f.seek(0x11076c4)
        length, _, rel, span = struct.unpack("<IIiI", f.read(16))
        require((length, 0x11076cc + rel, span) == (80, START, END-START), "FDE")
        f.seek(0x23cdf16-0x1000)
        caller = next(decoder.disasm(f.read(5), 0x23cdf16))
        require(asm(caller) == "call 0x23ce3e0", "caller")
        f.seek(START-0x1000)
        data = f.read(span)
    digest = hashlib.sha256(data).hexdigest()
    require(digest == "f368a91f2695393be27d5e8c118f054a5bfeb35385651a5b69e329909d83c0db", "body")
    rows = decode(data, START)
    print("RE-006 #3915 node115", NODE, "Capstone", cs.__version__)
    print("0x23cdf16", caller.bytes.hex(), asm(caller), "FDE", span, digest, len(rows))
    check(rows, {
        0x23cf538: "mov rdx, qword ptr [r8 + 0x88]",
        0x23cf53f: "imul rbx, rax, 0x110",
        0x23cf546: "cmp dword ptr [rdx + rbx], 2",
        0x23cf54a: "je 0x23cf82f",
        0x23cf550: "lea rcx, [rdx + rbx]",
        0x23cf564: "movzx edi, byte ptr [rcx + 0xd2]",
        0x23cf571: "test dil, dil",
        0x23cf574: "cmovne rax, rsi",
        0x23cf589: "movzx ecx, dil",
        0x23cf58d: "mov dword ptr [rsp + 0x40], ecx",
        0x23cf591: "shl ecx, 5",
        0x23cf954: "call 0x23fea20",
        0x23cf993: "mov rcx, qword ptr [rax + 0x88]",
        0x23cf99a: "mov r15, qword ptr [rcx + rbx]",
        0x23cf99e: "cmp r15, 2",
        0x23cf9a2: "je 0x23cf82f",
        0x23cf9c7: "add rbx, rcx",
        0x23cf9d6: "lea rsi, [rbx + 8]",
        0x23cf9da: "lea rdi, [rsp + 0x98]",
        0x23cf9e2: "mov edx, 0x108",
        0x23cf9e7: "call qword ptr [rip + 0x410fb1b]",
        0x23cf9ed: "mov qword ptr [rbx], 2",
        0x23cfa52: "movzx eax, byte ptr [rsp + 0x162]",
        0x23cfa90: "mov byte ptr [rsp + 0x26c], al",
        0x23cfa97: "mov qword ptr [rsp + 0x220], 2",
        0x23cfac6: "lea rsi, [rsp + 0x220]",
        0x23cface: "mov edx, 0x2b8",
        0x23d0274: "call 0x2a8b370",
        0x23d0295: "mov ecx, dword ptr [rsp + 0x40]",
        0x23d029c: "call qword ptr [rip + 0x41157a6]",
    })
    require(0x162-0x98+8 == 0xd2 and 0x26c-0x220 == 0x4c, "layout")
    require(stack_access(rows, 0x23cf58d, END, 0x40) == [0x23cf58d, 0x23d0295], "spill")
    require(stack_access(rows, 0x23cf9ed, 0x23cfa90, 0x162) == [0x23cfa52], "copy")
    release = 0x23d029c
    require(reaches(rows, START, release), "no release")
    for pc in (0x23cf564, 0x23cf58d, 0x23cf99a, 0x23cf9e7, 0x23cfa52,
               0x23cfa90, 0x23cfad3, 0x23d0274, 0x23d0295):
        require(not reaches(rows, START, release, pc), hex(pc))
    require(reaches(rows, START, release, 0x23cf954) and
            reaches(rows, START, 0x23cf954) and reaches(rows, 0x23cf954, release), "age")
    print("9 mandatory sites on ordinary release paths, maintenance optional")
    return ("removed", "before")


def baseline():
    data = (OLD / "bodies.bin").read_bytes()[:8485]
    digest = hashlib.sha256(data).hexdigest()
    require(digest == "65caf6f2dee50c31d2d305593832b1fd91c132617e32fb7b090f0037ad34a2cf", "old")
    print("registered cancel_perp", len(data), digest)
    rows = decode(data, 0)
    rel = json.loads((OLD / "comparison.json").read_text(encoding="utf-8"))["comparisons"]["0x23ce3e0"]["object"]
    names = {x["offset"]: x["name"] for x in rel["relocations"]}
    require(names[0x1610] == names[0x1643] == "memcpy" and "7release" in names[0x1d66], "old calls")
    check(rows, {
        0x15fa: "lea rsi, [r15 + 8]", 0x1601: "lea rdi, [rsp + 0x210]",
        0x1609: "mov edx, 0x108", 0x160e: "call qword ptr [rip]",
        0x162c: "lea rdi, [rsp + 0xa8]", 0x1634: "mov edx, 0x108",
        0x1639: "lea rsi, [rsp + 0x210]", 0x1641: "call qword ptr [rip]",
        0x16a3: "movzx eax, byte ptr [rsp + 0x172]",
        0x16ab: "mov byte ptr [rsp + 0x78], al",
        0x1715: "movzx edx, byte ptr [rsp + 0x78]",
        0x171a: "mov byte ptr [rax + rcx + 0x4c], dl",
        0x1d21: "mov r8d, dword ptr [rsp + 0x170]",
        0x1d3d: "shr r8d, 0x10", 0x1d41: "and r8d, 1", 0x1d65: "call 0x1d6a",
    })
    require(stack_access(rows, 0x1647, 0x1d65, 0x172) == [0x16a3, 0x1d21], "old loads")
    return ("removed", "removed")


def project(mode):
    with tempfile.TemporaryDirectory() as tmp:
        obj, raw = Path(tmp)/"side.o", Path(tmp)/"side.bin"
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--crate-type", "lib", "-O", "--emit=obj", "--cfg", mode,
                        HERE/"side.rs", "-o", obj], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text.sides", obj, raw], check=True)
        return raw.read_bytes()


def sources(data):
    ops = list(decode(data, 0).values())
    require(len(ops) == 3 and asm(ops[-1]) == "ret", "probe shape")
    regs = {}
    for i in ops[:-1]:
        dst, src = i.operands
        name = i.reg_name(dst.reg)
        if i.mnemonic == "movzx" and src.type == cs.CS_OP_MEM:
            require(src.mem.disp == 0xd2 and src.size == 1 and not src.mem.index, "side offset")
            regs[name] = {"rsi": "removed", "rdi": "before"}[i.reg_name(src.mem.base)]
        else:
            require(asm(i) == "mov edx, eax", "unexpected transfer")
            regs[name] = regs["eax"]
    return regs["eax"], regs["edx"]


def main():
    expected, prior = target(), baseline()
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for mode in ("original", "revised"):
        data = project(mode)
        require(data == project(mode), "build drift")
        actual = sources(data)
        print(mode, "two builds", data.hex(), "event/release", *actual)
        require(actual == (prior if mode == "original" else expected), mode)
        failures = []
        for pair in itertools.product(range(2), repeat=2):
            values = dict(zip(("before", "removed"), pair))
            want = tuple(map(values.get, expected))
            got = tuple(map(values.get, actual))
            print("inputs", pair, "expected", want, "got", got)
            if want != got:
                failures.append(pair)
        require(failures == ([(0, 1), (1, 0)] if mode == "original" else []), "controls")
        print("source discrimination failures", len(failures), "/ 4")
    corrupted = bytearray(data)
    load = decode(data, 0)[7]
    corrupted[load.address + load.disp_offset] ^= 1
    try:
        sources(bytes(corrupted))
    except ValueError as error:
        require(str(error) == "side offset", "wrong rejection")
        print("rejected changed release field +0xd3")
    else:
        raise ValueError("accepted changed release field")


if __name__ == "__main__":
    main()
