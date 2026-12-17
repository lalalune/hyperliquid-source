"""Static only. Run from repo root with assertions enabled."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")

packet = Path(__file__).parent
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def section(name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s.data()


t, code = section(".text")
r, ro = section(".rodata")
d, data = section(".data.rel.ro")
u, unwind = section(".eh_frame")
rela = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1])}


def relative(slot):
    k, v = rela[slot]
    assert k == 8
    return v


def frame(fde, start, end):
    _, cie, delta, size = struct.unpack_from("<IIiI", unwind, fde-u)
    assert fde+4-cie == 0x103d604 and fde+8+delta == start and start+size == end
    raw = code[start-t:end-t]
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    print("FDE", hex(fde), hex(start), hex(end), size, hashlib.sha256(raw).hexdigest())
    return ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+op.mem.disp


def check(body, addr, expected):
    i = body[addr]
    assert i.mnemonic+" "+i.op_str == expected, (hex(addr), i.mnemonic, i.op_str)
    print(hex(addr), expected)


def anchor(body, site, reg, slot, file, line, col, call, helper):
    name = ("/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-rpc-types-eth/src/"+file).encode()
    a = relative(slot)
    assert ro[a-r:a-r+len(name)] == name
    assert struct.unpack_from("<QII", data, slot-d+8) == (len(name), line, col)
    i = body[site]
    assert i.mnemonic == "lea" and i.op_str.startswith(reg+", ") and rip(i) == slot
    j = body[call]
    assert j.mnemonic == "call" and relative(rip(j)) == helper
    print(file, line, col, hex(a), hex(slot), hex(site), reg, hex(call), hex(rip(j)), hex(helper))


tx = frame(0x1075f0c, 0x16ef450, 0x16ef624)
flt = frame(0x1131b44, 0x26e6df0, 0x26e9c27)
caller = frame(0x107aee0, 0x171fb30, 0x1720361)
outer = frame(0x10ae4c8, 0x1d6bdb0, 0x1d6bfb0)
check(caller, 0x1720186, "mov qword ptr [rsp + 0x2c0], 4")
check(caller, 0x1720192, "lea rsi, [rsp + 0x2c0]")
check(caller, 0x172019a, "lea rdx, [rsp + 0xe8]")
check(caller, 0x17201a5, "call 0x16ef450")
check(outer, 0x1d6be42, "call 0x26e6df0")
anchor(tx, 0x16ef5fc, "rdi", 0x640b6e0, "transaction/mod.rs", 194, 17, 0x16ef603, 0x1681da0)
anchor(flt, 0x26e9807, "rdx", 0x6437298, "filter.rs", 1072, 21, 0x26e9818, 0x1680cbf)
for site, msg in [(0x1681da7, b"attempt to add with overflow"),
                  (0x1680cef, b" index out of bounds: the len is "),
                  (0x26e8745, b"exceeded maximum topics len")]:
    a = rip(next(md.disasm(code[site-t:site-t+7], site)))
    assert ro[a-r:a-r+len(msg)] == msg
    print(hex(site), hex(a), msg)
for a, op in [(0x26e8732, "cmp qword ptr [rsp + 0x388], 4"),
              (0x26e8743, "jbe 0x26e87a7"), (0x26e874c, "mov esi, 0x1b"),
              (0x26e8751, "call 0x2e322d0"), (0x26e90ac, "cmp r12, 4"),
              (0x26e90b0, "je 0x26e9807"), (0x26e90b6, "lea r15, [r12 + r12*8]"),
              (0x26e980e, "mov edi, 4"), (0x26e9813, "mov esi, 4")]:
    check(flt, a, op)


def dispatch(buf):
    for site, targets in [
        (0x16ef4c6, [0x540, 0x4d6, 0x4d6, 0x4ef, 0x4d6]),
        (0x16ef49c, [0x500, 0x4ac, 0x4ac, 0x4dd, 0x4ac]),
        (0x16ef529, [0x579, 0x579, 0x539, 0x550, 0x539]),
    ]:
        base = rip(tx[site])
        edges = [base+x for x in struct.unpack_from("<5i", buf, base-r)]
        if edges != [0x16ef000+x for x in targets] or not all(x in tx for x in edges):
            raise ValueError("jump table mismatch")
        print(hex(base), *(hex(x) for x in edges))


dispatch(ro)
bad = bytearray(ro)
bad[0x47d430-r] ^= 1
try:
    dispatch(bad)
except ValueError as exc:
    print("corrupt .rodata 0x47d430 rejected", exc)
else:
    raise AssertionError("accepted changed target")
for a, i in tx.items():
    if 0x16ef47f <= a < 0x16ef594 or a in (0x16ef5da, 0x16ef5de):
        print(hex(a), i.mnemonic, i.op_str)
k, _ = rela[rip(tx[0x16ef58e])]
assert k & 0xffffffff == 6 and elf.get_section_by_name(".dynsym").get_symbol(k >> 32).name == "memcpy"
print("GLOB_DAT memcpy", hex(rip(tx[0x16ef58e])))

with tempfile.TemporaryDirectory(dir="work") as tmp:
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust+["-V"], text=True).strip())
    flags = rust+["--edition=2021", "-O", "-C", "overflow-checks=yes", str(packet/"fee.rs")]
    obj = tmp+"/fee.o"
    subprocess.run(flags+["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    raw = ELFFile(open(obj, "rb")).get_section_by_name(".text.price").data()
    print("projection", len(raw), "target frame", 468)
    new = list(md.disasm(raw, 0))
    for addr, off, count in [(0x16ef50e, 0x2d, 4), (0x16ef568, 0x5a, 8)]:
        def sequence(items, start):
            return [i.mnemonic for i in items if i.address >= start][:count]
        ops = sequence(new, off)
        assert len(ops) == count and ops == sequence(tx.values(), addr)
        print(hex(addr), hex(off), *ops)
    subprocess.run(flags+["--test", "-o", tmp+"/test"], check=True)
    result = subprocess.check_output([tmp+"/test", "--nocapture"], text=True)
    print(next(line for line in result.splitlines() if "fee boundary cases" in line))
