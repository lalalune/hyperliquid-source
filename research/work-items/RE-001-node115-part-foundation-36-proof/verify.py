"""Static RE-001 comparison. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import platform

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
source = Path("src/node115-gated-byte-consume/lib.rs")
target = Path("artifacts/node/115/hl-node")
leaf, vector = 0x232b1b0, 0x232bd60
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def compare(body, compiled):
    if body != compiled:
        raise ValueError("raw body differs")


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    if not (sum(i.size for i in ins.values()) == len(data)):
        raise AssertionError()
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def fde(addr, start, end, cie):
    length, back, delta, size = unpack_from("<IIiI", frames, addr - base)
    if not (12 <= length <= len(frames) - (addr - base) - 4):
        raise AssertionError()
    if not (addr + 4 - back == cie):
        raise AssertionError()
    aug = frames[cie - base + 4:cie - base + 25]
    if not (aug.startswith(bytes(4) + b"\x01z")):
        raise AssertionError()
    if not (aug[12 if cie == 0xca6ed8 else 20] == 0x1b):
        raise AssertionError()
    if not ((addr + 8 + delta, size) == (start, end - start)):
        raise AssertionError()
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{end:#x}) {size}")
    return decode(code[start - va:end - va], start)


def check_leaf(ins):
    pending, seen, returns = [leaf], set(), set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == "ret":
            returns.add(pc)
            continue
        if not (not i.group(cs.CS_GRP_CALL)):
            raise AssertionError()
        if i.group(cs.CS_GRP_JUMP):
            if not (i.mnemonic in ("jne", "je", "jae")):
                raise AssertionError()
            pending.append(i.operands[0].imm)
        pending.append(pc + i.size)
    if not (seen == ins.keys() and len(seen) == 28):
        raise AssertionError()
    if not (returns == {0x232b1f8, 0x232b204, 0x232b208}):
        raise AssertionError()
    for i in ins.values():
        show(i)


def check_dispatch(data):
    slots = [table + x for x in unpack_from("<7i", data)]
    if slots[0] != 0x2b6af4a or not all(x in caller for x in slots):
        raise ValueError("invalid dispatch")
    print("table", hex(table), *map(hex, slots))


def xref(ins, pc):
    i = ins[pc]
    if not (i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")):
        raise AssertionError()
    if not (pc + i.size + i.disp == leaf):
        raise AssertionError()
    for name in ("lea", "lea", "mov", "call", "movzx", "cmp", "jne"):
        i = ins[pc]
        if not (i.mnemonic == name):
            raise AssertionError()
        if name == "call":
            if not (i.operands[0].imm == vector):
                raise AssertionError()
        elif name == "cmp":
            if not (i.operands[1].imm == 0x12):
                raise AssertionError()
        elif name == "jne":
            if not (i.operands[0].imm in ins):
                raise AssertionError()
        show(i)
        pc += i.size


print("RE-001 #3906", platform.machine(), platform.system(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with target.open("rb") as f:
    if not (sha256(f.read()).hexdigest() == digest):
        raise AssertionError()
    print(target, digest)
    f.seek(0)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    va, code = text["sh_addr"], text.data()
    eh = elf.get_section_by_name(".eh_frame")
    base, frames = eh["sh_addr"], eh.data()
    table = 0x604ba4
    f.seek(next(elf.address_offsets(table, 28)))
    data = f.read(28)

body = code[leaf - va:leaf - va + 89]
check_leaf(fde(0xd0092c, leaf, 0x232b209, 0xca6ed8))
print(source, sha256(source.read_bytes()).hexdigest())
with TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "reader.o"
    cmd = ["rustc", "+1.95.0", "--crate-name", "node115_gated_byte_consume",
           "--edition", "2024", "--crate-type", "lib", "-O", "--emit=obj", str(source)]
    print(*cmd, "-o <temp>/reader.o")
    check_output(cmd + ["-o", str(obj)])
    with obj.open("rb") as f:
        objelf = ELFFile(f)
        sym, = [s for s in objelf.get_section_by_name(".symtab").iter_symbols()
                if "7consume17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
        idx = sym["st_shndx"]
        if not (not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == idx
                       for s in objelf.iter_sections())):
            raise AssertionError()
        compiled = objelf.get_section(idx).data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(compiled)):
            raise AssertionError()
        print(sym.name, compiled.hex())
compare(body, compiled)
print("raw equal", len(body), sha256(body).hexdigest(), "relocations=0 mask=none")
caller = fde(0x1185874, 0x2b6aea0, 0x2b6bae9, 0x103d604)
other = fde(0x11b2f7c, 0x2e37230, 0x2e37358, 0x103d604)
callee = fde(0xd009c8, vector, 0x232be87, 0xca6ed8)
for pc, i in caller.items():
    if 0x2b6af16 <= pc < 0x2b6af4a:
        show(i)
if not (caller[0x2b6af30].op_str == "r8, 6"):
    raise AssertionError()
if not (caller[0x2b6af34].mnemonic == "ja"):
    raise AssertionError()
if not (0x2b6af41 + caller[0x2b6af3a].disp == table):
    raise AssertionError()
if not (caller[0x2b6af41].op_str == "rcx, dword ptr [rax + r8*4]"):
    raise AssertionError()
if not (caller[0x2b6af45].op_str == "rcx, rax"):
    raise AssertionError()
if not (caller[0x2b6af48].op_str == "rcx"):
    raise AssertionError()
check_dispatch(data)
xref(caller, 0x2b6af4a)
xref(other, 0x2e37285)
for i in callee.values():
    if not (not any(i.reg_name(r) in ("rdx", "edx", "dx", "dh", "dl")
                   for r in i.regs_access()[0])):
        raise AssertionError()
    if i.mnemonic == "call":
        if not (i.operands[0].imm == 0x2cd7ac0):
            raise AssertionError()
        show(i)
        break
    if not (not i.group(cs.CS_GRP_JUMP)):
        raise AssertionError()
else:
    raise AssertionError("missing inner call")
for fn, args in [(compare, (body[:33] + b"\x77" + body[34:], compiled)),
                 (check_dispatch, (data[4:8] + data[4:],))]:
    try:
        fn(*args)
    except ValueError as err:
        print("rejected", err)
    else:
        raise AssertionError("accepted corruption")
