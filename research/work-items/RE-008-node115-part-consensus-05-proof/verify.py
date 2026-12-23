"""Static #115 caller and scratch-policy check. Never maps executable memory."""
import hashlib
import mmap
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
SRC = ROOT / "src/node115-adjacent-last"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("Run without Python optimization")
for unit in ("lib.rs", "caller.rs", "tests/caller.rs"):
    print(unit, hashlib.sha256((SRC / unit).read_bytes()).hexdigest())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
CALLER, SORT, LEAF = 0x4dfe6d0, 0x4f36650, 0x5b2d510
code, slots = {}, {}
with open(ROOT / "artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        assert hashlib.sha256(data).hexdigest() == SHA
        print("RE-008 #3926 Linux x86-64 #115", SHA, "Capstone", cs.__version__)

        def offset(va):
            return next(elf.address_offsets(va))

        rela = elf.get_section_by_name(".rela.dyn")
        for addr, kind, add in struct.iter_unpack("<QQq", rela.data()):
            if addr in (0x64e8050, 0x64df480, 0x64df498, 0x64df4a0):
                assert kind == 8
                slots[addr] = add
                print("RELATIVE", hex(addr), "->", hex(add))
        assert slots == {0x64e8050: SORT, 0x64df480: 0x6355830,
                         0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
        hdr = elf.get_section_by_name(".eh_frame_hdr")
        base = hdr["sh_addr"]
        h = hdr.data()
        assert h[:4] == bytes.fromhex("011b033b")
        frames = {base + start: base + fp for start, fp in struct.iter_unpack("<ii", h[12:])}
        for start, end in [(CALLER, 0x4dff979), (SORT, 0x4f36764), (LEAF, 0x5b2d648),
                           (0x53ec830, 0x53ec931), (0x4f643e0, 0x4f64a73),
                           (0x5160b30, 0x5160cac), (0x58046d0, 0x580481e)]:
            fp = frames[start]
            delta, size = struct.unpack_from("<iI", data, offset(fp) + 8)
            assert (fp + 8 + delta, size) == (start, end - start)
            body = data[offset(start):offset(start)+size]
            print("FDE", hex(fp), hex(start), hex(end), hashlib.sha256(body).hexdigest())
            if start not in (CALLER, SORT, LEAF):
                continue
            ins = list(md.disasm(body, start))
            assert sum(i.size for i in ins) == size
            code.update((i.address, i) for i in ins)
            for i in ins:
                if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                    assert start <= i.operands[0].imm < end and i.operands[0].imm in code
                if (start == SORT or 0x4dff12e <= i.address <= 0x4dff17b
                        or 0x4dff82e <= i.address <= 0x4dff846
                        or 0x4dff858 <= i.address <= 0x4dff866
                        or i.address in (0x4dff1a5, 0x4dff1d5, LEAF, 0x5b2d643)):
                    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def target(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.mem.base == cs.x86.X86_REG_RIP
    return slots[i.address + i.size + op.mem.disp]


assert code[0x4dff136].op_str == "rsi, qword ptr [rsp + 0x210]"
assert code[0x4dff152].op_str == "rdi, [rsp + 0x200]"
assert code[0x4dff16f].op_str == "rdx, qword ptr [rsp + 0x210]"
assert code[0x5b2d643].op_str == "qword ptr [rdi + 0x10], rdx"
assert target(code[0x4dff15a]) == LEAF
assert target(code[0x4dff1a5]) == 0x5160b30 and target(code[0x4dff1d5]) == 0x58046d0

# Evaluate only the integer slice of the wrapper. Calls are observation
# points with synthetic returns. Stack saves are balanced on normal return.
MASK = (1 << 64) - 1
aliases = dict(eax="rax", ebx="rbx", ecx="rcx", edx="rdx", edi="rdi",
               al="rax", cl="rcx", r8b="r8", r8d="r8")
visited = set()


def trace(n, null=False):
    regs = dict(rsp=0x100008, rdi=0x200000, rsi=n, rdx=0x300000)
    heap = 0x400000
    allocated = None
    result = None
    pc = SORT
    for _ in range(85):
        visited.add(pc)
        i = code[pc]
        pc += i.size
        m, ops = i.mnemonic, i.operands

        def read(o):
            if o.type == cs.CS_OP_IMM:
                return o.imm
            name = i.reg_name(o.reg)
            return regs[aliases.get(name, name)] % (1 << (8 * o.size))

        def write(value):
            name = i.reg_name(ops[0].reg)
            key = aliases.get(name, name)
            keep = regs.get(key, 0) & ~255 if ops[0].size == 1 else 0
            regs[key] = keep | (value % (1 << (8 * ops[0].size)))

        if m in ("push", "pop"):
            regs["rsp"] += 8 if m == "pop" else -8
        elif m in ("mov", "movabs"):
            write(read(ops[1]))
        elif m in ("cmp", "test"):
            a, b = map(read, ops)
            z, carry = (a == b, a < b) if m == "cmp" else (not (a & b), False)
        elif m.startswith(("set", "cmov", "j")):
            cond = {"b": carry, "be": carry or z, "ae": not carry,
                    "a": not carry and not z, "ne": not z, "e": z, "mp": True}
            if m.startswith("set"):
                write(int(cond[m[3:]]))
            elif m.startswith("cmov"):
                if cond[m[4:]]:
                    write(read(ops[1]))
            elif cond[m[1:]]:
                pc = target(i)
        elif m == "xor" and ops[0].reg == ops[1].reg:
            write(0)
            z, carry = True, False
        elif m in ("add", "sub", "shl", "shr", "xor", "or"):
            a, b = map(read, ops)
            value = {"add": lambda: a+b, "sub": lambda: a-b, "shl": lambda: a<<b,
                     "shr": lambda: a>>b, "xor": lambda: a^b, "or": lambda: a|b}[m]()
            write(value)
            z, carry = read(ops[0]) == 0, False  # only ZF consumed after OR / SHR
        elif m == "call":
            callee = target(i)
            if callee == 0x6355830:
                allocated = regs["rdi"]
                regs["rax"] = 0 if null else heap
            elif callee == 0x141e264:
                if allocated is None:
                    assert regs["rdi"] == 0
                    return "overflow"
                assert null and (regs["rdi"], regs["rsi"]) == (4, allocated)
                return "null"
            elif callee == 0x4f643e0:
                assert (regs["rdi"], regs["rsi"], regs["r9"]) == (0x200000, n, 0x300000)
                if allocated is None:
                    assert regs["rdx"] == regs["rsp"] == 0xfffe0 - 4096
                    result = f"stack {regs['rcx']} {regs['r8']}"
                else:
                    assert regs["rdx"] == heap and regs["rcx"] * 32 == allocated
                    assert regs["r8"] == 0
                    result = f"heap {allocated}"
            else:
                assert callee == 0x635de30 and allocated and result
                assert (regs["rdi"], regs["rsi"], regs["rdx"]) == (heap, allocated, 0)
                allocated = None
            for reg in ("rdi", "rsi", "rdx", "rcx", "r8", "r9"):
                regs.pop(reg, None)
        elif m == "ret":
            assert result and allocated is None and regs["rsp"] == 0x100008
            return result
        else:
            raise ValueError(i.op_str)
    raise ValueError("CFG did not terminate")


def decision(addr, count, register):
    cmp = code[addr]
    jump = code[addr + cmp.size]
    assert cmp.mnemonic == "cmp" and cmp.reg_name(cmp.operands[0].reg) == register
    boundary = cmp.operands[1].imm
    taken = {"jae": count >= boundary, "jbe": count <= boundary}[jump.mnemonic]
    return target(jump) if taken else jump.address + jump.size


def expected(n):
    entry = decision(0x4dff148, n, "rsi")
    if entry == 0x4dff152:
        plan = "skip"
    else:
        assert entry == 0x4dff82e
        path = decision(entry, n, "rsi")
        if path == 0x4dff834:
            assert target(code[0x4dff841]) == 0x53ec830
            assert target(code[0x4dff846]) == 0x4dff152
            plan = "insert"
        else:
            assert path == 0x4dff858 and target(code[0x4dff860]) == SORT
            assert target(code[0x4dff866]) == 0x4dff152
            plan = trace(n)
    if n <= 129:
        # Independent run-end oracle for the two sorted probe families.
        for duplicate in [False, True]:
            keys = [max(0, i - int(duplicate)) for i in range(n)]
            ends = [i for i, key in enumerate(keys) if i+1 == n or keys[i+1] != key]
            branch = decision(0x4dff177, len(ends), "rdx")
            kind = {0x4dff1b6: "ring", 0x4dff17d: "tree"}[branch]
            plan += f" {kind} {len(ends)} {ends[0] if ends else 0}"
    return plan


limit = 2 * (((1 << 63) - 1) // 32)
counts = sorted(set(range(131)) | {x+d for x in (250000, 500000, limit, 1 << 60)
                                   for d in (-1, 0, 1)} | {MASK})
want = [expected(n) for n in counts]
for n in (129, 250001, 500001):
    assert trace(n, null=True) == "null"
    print("null -> error(4, bytes)", n)
print("wrapper visited", len(visited), "instructions", sum(code[v].size for v in visited), "bytes")
with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
    lib = str(Path(tmp) / "libnode115_adjacent_last.rlib")
    driver = str(Path(tmp) / "probe")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    subprocess.run(rust + ["--crate-type=lib", "--crate-name=node115_adjacent_last",
                           SRC / "lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [P / "probe.rs", "--extern", "node115_adjacent_last=" + lib,
                           "-o", driver], check=True)
    actual = subprocess.check_output([driver], text=True, input="".join(f"{n}\n" for n in counts)).splitlines()
assert len(actual) == len(want)
for n, result, oracle in zip(counts, actual, want):
    assert result == oracle, (n, result, oracle)
    if n in (0, 1, 2, 20, 21, 63, 64, 65, 66, 127, 128) or n >= 129:
        print(n, result)

for addr, before, after, n in [(0x4dff177, 64, 63, 65), (0x4f366e9, 65, 64, 64),
                               (0x4f36666, 0xe9, 0xe1, 500001)]:
    orig = code[addr]
    raw = bytearray(orig.bytes)
    assert raw[-1] == before
    raw[-1] = after
    code[addr], = md.disasm(bytes(raw), addr)
    changed = expected(n)
    assert changed != actual[counts.index(n)]
    print("rejected", hex(addr), orig.bytes.hex(), raw.hex(), n, changed)
    code[addr] = orig
print("PASS", len(counts), "plans, 260 post-sort fixtures, 3 null paths, 3 byte mutations")
