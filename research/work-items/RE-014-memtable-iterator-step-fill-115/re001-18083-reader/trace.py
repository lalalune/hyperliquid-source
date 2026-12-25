"""RE-001 #18083. Static write sets between two virtual getter calls."""
import contextlib
import io
from pathlib import Path
import sys

from capstone import CS_AC_WRITE, CS_GRP_JUMP, CS_OP_MEM
from capstone.x86 import X86_REG_RSP, X86_REG_RBX

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "re001-18083-skiplist-buffer"))
from resolve import load

STEP, READ, LEAF = 0x5f08790, 0x5f07670, 0x61c3530
GET = {0x64d2630: 0x6062fe0, 0x64d2698: 0x6063000}
windows = {STEP: 0x5f08a2b, READ: 0x5f081cb, LEAF: 0x61c389d,
           **{a: a+13 for a in GET.values()}}
with contextlib.redirect_stdout(io.StringIO()) as raw:
    _, code, slots = load(windows, {f"{a:016x}" for a in GET})
assert slots == GET
print("RE-001 #18083 node115")
for line in raw.getvalue().splitlines():
    if not line.startswith(("5f0", "61c", "606")):
        print(line)

seen = set()


def walk(pc, end, taken):
    path = []
    while pc != end:
        i = code[pc]
        assert i not in path and i.mnemonic != "ret"
        path.append(i)
        if i.group(CS_GRP_JUMP) and (pc in taken or i.mnemonic == "jmp"):
            pc = i.operands[0].imm
        else:
            pc += i.size
    assert taken <= {i.address for i in path if i.group(CS_GRP_JUMP)}
    seen.update(i.address for i in path)
    return path


def stores(path):
    writes = []
    for i in path:
        for o in i.operands:
            if o.type == CS_OP_MEM and o.access & CS_AC_WRITE:
                assert not o.mem.index and not o.mem.segment
                writes.append((i.reg_name(o.mem.base), o.mem.disp, o.size))
    return writes


def check():
    outer = walk(0x5f0895a, 0x5f08854, {0x5f089ae, 0x5f089ca})
    assert [i.op_str for i in outer if i.mnemonic == "call"] == [
        "qword ptr [rax + 0x18]", hex(READ), "qword ptr [rax + 0x18]"]
    for a in (0x5f0895a, 0x5f0884a):
        assert code[a].op_str == "rdi, qword ptr [rbx + 0x50]"
        assert code[a+4].op_str == "rax, qword ptr [rdi]"
    assert stores(outer) == [("rsp", 0, 4), ("rbx", 104, 4),
                             ("rbx", 108, 2), ("rsp", 4, 2),
                             ("rsp", 8, 8), ("rbx", 112, 8)]
    for a in GET.values():
        getter = [code[a+j] for j in (0, 4, 8, 12)]
        seen.update(i.address for i in getter)
        assert not stores(getter) and getter[3].mnemonic == "ret"
        assert getter[1].op_str == f"rax, qword ptr [rdi + {hex(16 if a == 0x6062fe0 else 56)}]"
        assert getter[2].mnemonic == "add" and getter[2].op_str == "rax, 8"

    # key length 8, value length 0. Both lengths have short prefixes.
    common = {0x5f076b1, 0x5f0785b, 0x5f07715}
    for width, branches in [(1, {0x5f077ee, 0x5f078d7}), (2, set()),
                            (4, {0x5f077de, 0x5f078d7}), (8, {0x5f077e4, 0x5f078d7})]:
        path = walk(READ, 0x5f07847, common | branches)
        assert code[0x5f07847].mnemonic == "ret"
        seen.add(0x5f07847)
        assert [i.op_str for i in path if i.mnemonic == "call"] == [hex(LEAF)]*4
        assert [i.operands[0].size for i in path if i.mnemonic == "cmp"
                and i.operands[0].type == CS_OP_MEM] == [width]
        assert [i.op_str for i in path if X86_REG_RBX in i.regs_access()[1]] == ["rbx, rdi", "rbx"]
        writes = stores(path)
        assert all(b == "rsp" and 0 <= d <= 456-s for b, d, s in writes[:-3])
        assert writes[-3:] == [("rbx", 0, 4), ("rbx", 4, 2), ("rbx", 8, 8)]
        assert code[0x5f07808].op_str == "eax, eax" and code[0x5f07808].mnemonic == "xor"
        assert code[0x5f0780a].op_str == "dword ptr [rbx], 0"
        if width == 1:
            print("reader writes", writes)
        print("equal width", width, "reader instructions before ret", len(path))
    for length, branch, ret in [(0, {0x61c3761}, 0x61c3831),
                                (1, set(), 0x61c35a3), (8, {0x61c375c}, 0x61c35a3)]:
        path = walk(LEAF, ret, {0x61c3544} | branch)
        assert code[ret].mnemonic == "ret"
        seen.add(ret)
        assert not stores(path)
        assert all(i.mnemonic not in ("push", "pop", "call") and
                   not {X86_REG_RSP, X86_REG_RBX}.intersection(i.regs_access()[1]) for i in path)
        print("leaf length", length, "no stores or calls")
    print("outer writes", stores(outer))


check()
for a in sorted(seen):
    i = code[a]
    print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())

for a, replacement in [(0x5f08986, 0x50), (0x5f0780a, 1), (0x5f0884a, 0x58)]:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    original = code[a]
    data = bytearray(original.bytes)
    data[2 if a == 0x5f0780a else -1] = replacement
    code[a], = md.disasm(bytes(data), a)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            check()
    except AssertionError:
        print("rejected", hex(a), data.hex())
    else:
        raise AssertionError(hex(a))
    finally:
        code[a] = original
