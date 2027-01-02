"""RE-005 #3907. Static #115 caller constraints and two offline Rust decoders."""
import hashlib
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 node115", digest, platform.system(), platform.machine(),
      platform.python_version(), "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
caller, root, twin, slow, writer = 0x2706b60, 0x2935ae0, 0x5659e00, 0x58225c0, 0x5822700
bodies = {}
with target.open("rb") as stream:
    elf = ELFFile(stream)

    def read(section, va, size):
        sec = elf.get_section_by_name(section)
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - size
        stream.seek(sec["sh_offset"] + off)
        return stream.read(size)

    # zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4
    cie = 0xca6ed8
    assert read(".eh_frame", cie + 4, 13) == bytes.fromhex("00000000 01 7a5200 01 78 10 01 1b")
    for addr, fde, size in [(caller, 0xd46f8c, 1073), (root, 0xd6ef84, 357),
                            (twin, 0xf8baac, 357), (slow, 0xf9c6ec, 316),
                            (writer, 0xf9c728, 14)]:
        length, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
        assert length >= 12 and fde + 4 - back == cie
        assert (fde + 8 + delta, span) == (addr, size)
        data = read(".text", addr, size)
        code = {i.address: i for i in md.disasm(data, addr)}
        assert sum(i.size for i in code.values()) == size
        for i in code.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm in code
        bodies[addr] = code
        print(f"FDE {fde:x} {addr:x}+{size} insns={len(code)}", hashlib.sha256(data).hexdigest())

    slots = {0x64e6c38: slow, 0x64e6c40: writer, 0x64e7f78: writer}
    relas = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    assert {a: v for a, k, v in relas if a in slots and k == 8} == slots
    for a in (root, twin, slow):
        code = bodies[a]
        calls = [i for i in code.values() if i.mnemonic == "call"]
        assert all(i.operands[0].mem.base == cs.x86.X86_REG_RIP for i in calls)
        dest = [slots[i.address + i.size + i.disp] for i in calls]
        assert dest == ([writer, writer] if a == slow else [slow, writer])
        table, = [i.address + i.size + i.disp for i in code.values()
                  if i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP]
        edges = [table + d for d in struct.unpack("<4i", read(".rodata", table, 16))]
        assert all(e in code for e in edges)
        print(hex(a), "calls", *map(hex, dest), "table", hex(table), *map(hex, edges))
        if a == root:
            assert edges == [0x2935b2c, 0x2935b61, 0x2935b4a, 0x2935bb0]
        if a == slow:
            assert edges == [0x5822627, 0x5822641, 0x5822634, 0x58226cc]

c = bodies[caller]
for a, code in bodies.items():
    for pc, i in code.items():
        if (a == caller and (0x2706c85 <= pc <= 0x2706d19 or 0x2706db2 <= pc <= 0x2706dec
                             or 0x2706e01 <= pc <= 0x2706e22 or pc in (0x2706f0a, 0x2706f12))
                or a in (root, slow, writer) and (i.mnemonic in ("cmp", "call", "jbe", "ja", "jae", "shr", "neg", "xor")
                or pc in (0x58225d9, 0x58225dc, 0x582264c, 0x2935bfa, 0x2935c0d)
                or i.mnemonic == "mov" and i.operands[-1].type == cs.CS_OP_IMM)):
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def block(start, end):
    if isinstance(start, bool) or isinstance(end, bool) or end <= start:
        raise ValueError("block range must be non-empty")
    return b"".join(i.bytes for pc, i in c.items() if start <= pc < end)


# Exact guard, store-before-compare, two exits and call ABI.
guard = block(0x2706c9b, 0x2706cc3)
def check_guard(raw):
    if raw != bytes.fromhex("41833e01 753f 498b4e20 b002 4883f9f7 7711 498b5608 "
                            "4883c108 49894e20 4839d1 7622 e94c010000"):
        raise ValueError("claim guard mismatch")


check_guard(guard)
bad = bytearray(guard)
bad[0x2706cbc - 0x2706c9b] = 0x72  # jbe -> jb
try:
    check_guard(bad)
except ValueError:
    print("rejected corrupt guard 2706cbc: 76 -> 72")
else:
    raise AssertionError("strict limit accepted")
assert block(0x2706ce7, 0x2706d04) == bytes.fromhex(
    "498d7610 488d7c2420 31d2 e8e9ed2200 0fb6442420 3c12 0f85fd000000")
assert block(0x2706d04, 0x2706d11) == bytes.fromhex("488b442428 48898424a8000000")
assert block(0x2706f0a, 0x2706f19) == bytes.fromhex("488b8424a8000000 48898380000000")
assert c[0x2706cf2].operands[0].imm == root and c[0x2706d19].operands[0].imm == 0x2cd7ac0
assert not any("0x20]" in i.op_str.split(",")[0] and "r14" in i.op_str
               for pc, i in c.items() if pc > 0x2706cb5 and i.mnemonic == "mov")


def imm(code, pc):
    return code[pc].operands[-1].imm


maximum = (1 << 64) - 1
threshold = imm(c, 0x2706ca7) & maximum
charge = imm(c, 0x2706cb1)
r = bodies[root]
widths = [imm(r, pc) for pc in (0x2935b43, 0x2935b70, 0x2935b5a)]
assert widths == [imm(bodies[slow], pc) for pc in (0x5822627, 0x5822641, 0x5822634)]
first = imm(r, 0x2935afd)
cutoff = imm(r, 0x2935aec)


def expected(n, limit, data, *, strict=False):
    if limit is not None:
        if n > threshold:
            return f"{n} 0 limit"
        n += charge
        if n > limit or (strict and n == limit):
            return f"{n} 0 limit"
    if not data:
        return f"{n} 0 short 1"
    index = data[0] - first
    if index >= len(widths):
        short = len(data) <= cutoff
        src = bodies[slow] if short else r
        sites = (0x58226cf, 0x58226e7) if short else (0x2935bb6, 0x2935bc8)
        pc = sites[index - 3]
        x, y = (imm(src, p) for p in (pc, pc + 5))
        return f"{n} {int(short)} type {x+6} {y+6 if y < 6 else y}"
    width = 1 if index < 0 else widths[index]
    if len(data) < width:
        return f"{n} 1 short {width-len(data)}"
    u = data[0] if width == 1 else int.from_bytes(data[1:width], "little")
    value = u // 2 if u % 2 == 0 else -(u // 2) - 1
    return f"{n} {width} ok {value}"


states = [(maximum, None), (0, 7), (0, 8), (4, 13), (maximum-8, maximum),
          (maximum-8, maximum-1), (maximum-7, maximum), (maximum, maximum)]
inputs = [b""] + [bytes([m]) + bytes.fromhex("0192a3b4c5d6e7f8aa")[:k]
                  for m in range(256) for k in range(10)]
inputs += [b"\xfd" + u.to_bytes(8, "little") for u in (0, maximum-1, maximum)]
inputs += [bytes.fromhex("fb0000"), bytes.fromhex("fc00000000")]
cases = [(n, limit, data) for n, limit in states for data in inputs]
request = "".join(f"{n} {limit if limit is not None else '-'} " + " ".join(map(str, data)) + "\n"
                  for n, limit, data in cases)
result = subprocess.run([sys.argv[1]], text=True, input=request, capture_output=True)
if result.returncode:
    raise SystemExit(result.stderr)
strict_mismatches = 0
for case, line in zip(cases, result.stdout.splitlines(), strict=True):
    assert line == expected(*case), (case, line, expected(*case))
    strict_mismatches += line != expected(*case, strict=True)
    if case[0] == 0 and case[2] in (inputs[2558], inputs[2559], b"\xfd" + b"\xff"*8):
        print(case[2].hex(), "limit", case[1], "=>", line)
assert strict_mismatches == 2 * len(inputs)
print("strict-limit mutant mismatches", strict_mismatches)
print("dual Rust and static model agree", len(states), "states x", len(inputs), "inputs =", len(cases))
print("request/response sha256", *(hashlib.sha256(s.encode()).hexdigest() for s in (request, result.stdout)))
