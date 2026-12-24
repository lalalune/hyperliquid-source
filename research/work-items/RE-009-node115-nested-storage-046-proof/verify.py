"""RE-009 #3910. Static ELF and abstract stack facts, Linux x86-64 node #115."""
import hashlib
import json
import platform
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CORE, RAW, DROP, NEXT = 0x57c6530, 0x5828940, 0x52487b0, 0x51df460
work = Path("research/work-items")
owned = work / "RE-009-i3910-owned-open"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
digest = lambda data: hashlib.sha256(data).hexdigest()
print("RE-009 #3910 node115", SHA, platform.python_version(), cs.__version__, elftools.__version__)

with open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    f.seek(0)
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        data = f.read(size)
        assert len(data) == size
        return data

    bodies = {}
    for va, addr, length in [(CORE, 0x1376ac8, 2948), (RAW, 0xf9cdc0, 238),
                             (DROP, 0xf6393c, 196), (NEXT, 0x132edb8, 938)]:
        size, back, delta, span = struct.unpack("<IIiI", read(addr, 16))
        cie = read(addr + 4 - back, 25)
        assert size >= 13 and addr + 8 + delta == va and span == length
        if cie[8:14] == b"\x01zPLR\0":
            assert cie[23:25] == b"\x1b\x1b"
        else:
            assert cie[8:17] == b"\x01zR\0\x01\x78\x10\x01\x1b"
        bodies[va] = read(va, span)
        print(f"FDE {addr:x} [{va:x},{va+span:x}) {digest(bodies[va])}")
        if va == CORE:
            aug, off = struct.unpack("<Bi", read(addr + 16, 5))
            lsda = addr + 17 + off
            assert aug == 4 and lsda == 0x3cd9d8
            table = read(lsda, 228)

def rows(data):
    pos = 2

    def number():
        nonlocal pos
        value = 0
        for n in range(5):
            b = data[pos]
            pos += 1
            value |= (b & 127) << (7*n)
            if b < 128:
                return value
        raise ValueError("ULEB")

    assert data[:2] == b"\xff\x9b" and number() == 220 and number() == 1
    length = number()
    end = pos + length
    while pos < end:
        start, size, pad, action = [number() for _ in range(4)]
        yield CORE+start, CORE+start+size, CORE+pad if pad else 0, action
    assert pos == end

sites = list(rows(table))
assert len(sites) == 36
caller = json.loads((owned / "census.json").read_text())["records"][0]
src = (owned / "bodies.bin").read_bytes()[:len(bodies[CORE])]
assert caller["start"] == CORE and digest(src) == caller["source_body_sha256"]
diff = [n for n, (a, b) in enumerate(zip(src, bodies[CORE])) if a != b]
assert diff == caller["differences"] and len(diff) == 281
print("core raw unequal", len(diff), "of", len(src))
for call, name in [(0x57c69b4, "open_raw"), (0x57c6fdc, "BTreeMap")]:
    off = call + 1 - CORE
    reloc, = [r for r in caller["relocations"] if r["offset"] == off]
    assert (reloc["type"], reloc["width"], reloc["addend"]) == (4, 4, -4)
    assert name in reloc["symbol"]
    print(f"{call:x} PLT32 -4 {src[off:off+4].hex()} vs {bodies[CORE][off:off+4].hex()}",
          sum(n in diff for n in range(off, off+4)), "unequal", reloc["symbol"])

def peer(path, key):
    report = json.loads((work / ("RE-002-node115-" + path)).read_text())
    assert report["target_sha256"] == SHA
    return report[key]

drop, = [r for r in peer("hashbrown-collections-drop-link/linked-comparison.json", "records")
         if r["id"] == f"node115-coll-w12-{DROP:x}"]
it, = [r for r in peer("l1map-drop-layouts/comparison.json", "iterators") if r["start"] == NEXT]
assert digest(bodies[DROP]) == drop["linked_sha256"] and "BTreeMap" in drop["symbol"]
assert digest(bodies[NEXT]) == it["source_body_sha256"] and "dying_next" in it["symbol"]
print("linked peers", drop["symbol"], it["symbol"])

def decode(va, data):
    code = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in code.values()) == len(data)
    return code

code = {pc: i for va, data in bodies.items() for pc, i in decode(va, data).items()}
assert not any(i.group(cs.CS_GRP_JUMP) and
               (i.operands[0].type != cs.CS_OP_IMM or 0x57c6987 < i.operands[0].imm <= 0x57c69b4)
               for pc, i in code.items() if CORE <= pc < CORE + len(bodies[CORE]))
assert not any(0x57c6987 < pad <= 0x57c69b4 for _, _, pad, _ in sites)
site, = [row for row in sites if row[0] <= 0x57c69b4 < row[1]]
assert site == (0x57c69a7, 0x57c69b9, 0x57c6fd1, 0)
print("LSDA", *(hex(x) for x in site))

# Check the raw wrapper's sret alias and every direct store through that alias.
raw = [i for pc, i in code.items() if RAW <= pc < RAW+238]
assert [(i.mnemonic, i.op_str) for i in raw if cs.x86.X86_REG_RBX in i.regs_access()[1]] == [
    ("mov", "rbx, rdi"), ("pop", "rbx")]
stores = []
for i in raw:
    for n, o in enumerate(i.operands):
        if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RBX:
            assert n == 0 and i.mnemonic in ("mov", "movups") and not o.mem.index
            stores.append((i.address, o.mem.disp, o.size))
assert len(stores) == 7 and min(d for _, d, _ in stores) == 0 and max(d+s for _, d, s in stores) == 24
print("open_raw output writes (VA,offset,width)", [(hex(pc), d, s) for pc,d,s in stores])

# Abstract stack offsets relative to the caller. Unknown words may be moved,
# but never used as addresses or to settle a branch. No native execution.
def prove(ins, verbose=False):
    regs = {"rsp": 0}
    stack = {}
    reads = []
    calls = []
    zf = None

    def address(o):
        assert not o.mem.index and not o.mem.segment
        base = regs.get(i.reg_name(o.mem.base))
        assert base is not None
        return base + o.mem.disp

    def value(o):
        if o.type == cs.CS_OP_IMM:
            return o.imm
        if o.type == cs.CS_OP_REG:
            return regs.get(i.reg_name(o.reg))
        assert o.type == cs.CS_OP_MEM and o.size == 8
        a = address(o)
        if a >= 0:
            reads.append(a)
        return stack.get(a)

    def assign(o, v):
        assert o.size == 8
        if o.type == cs.CS_OP_REG:
            regs[i.reg_name(o.reg)] = v
        else:
            assert o.type == cs.CS_OP_MEM
            a = address(o)
            assert a < 0 or not calls
            stack[a] = v

    pc = 0x57c6987
    for _ in range(90):
        i = ins[pc]
        if verbose:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        pc += i.size
        op, args = i.mnemonic, i.operands
        sp = regs["rsp"]
        if i.address == 0x524881f:
            raise AssertionError("entered nonempty arm")
        if op == "mov":
            assign(args[0], value(args[1]))
        elif op == "lea":
            assign(args[0], address(args[1]))
        elif op == "xor":
            assert i.op_str in ("ecx, ecx", "eax, eax")
            regs["r" + i.op_str[1:3]] = 0
            zf = True
        elif op in ("cmp", "test"):
            a, b = map(value, args)
            assert a is not None and b is not None
            zf = a == b if op == "cmp" else (a & b) == 0
        elif op in ("je", "jne"):
            assert zf is not None
            if zf == (op == "je"):
                pc = args[0].imm
        elif op == "jmp":
            pc = args[0].imm
        elif op in ("add", "sub"):
            assert i.reg_name(args[0].reg) == "rsp"
            regs["rsp"] += value(args[1]) * (1 if op == "add" else -1)
            zf = None
        elif op == "push":
            regs["rsp"] -= 8
            stack[sp-8] = value(args[0])
        elif op == "pop":
            assign(args[0], stack[sp])
            regs["rsp"] += 8
        elif op == "call":
            assert args[0].type == cs.CS_OP_IMM
            dest = args[0].imm
            calls.append(dest)
            assert calls == [RAW, DROP, NEXT][:len(calls)]
            zf = None
            if dest == RAW:
                assert pc == site[1] and regs["rdi"] == 0xa0 and sp == 0
                assert stack.get(0x128) == 0, "root not initialized empty"
                assert stack.get(0x138) == 0, "length not initialized empty"
                assert reads == [0x98, 8]
                regs = {"rsp": sp}
                pc = site[2]
            else:
                if dest == DROP:
                    assert regs["rdi"] == 0x128, "wrong scratch address"
                else:
                    assert regs["rdi"] == sp and regs["rsi"] == sp+0x18
                    assert stack[sp+0x18] == stack[sp+0x58] == 0
                regs["rsp"] -= 8
                stack[sp-8] = pc
                pc = dest
        elif op == "ret":
            pc = stack[sp]
            regs["rsp"] += 8
            zf = None
            if pc == 0x57c6fe1:
                assert regs["rsp"] == 0 and calls == [RAW, DROP, NEXT]
                assert reads == [0x98, 8, 0x128]
                assert ins[pc].mnemonic == "jmp" and ins[pc].operands[0].imm == 0x57c6fe6
                print("scratch reads=+128 nested calls=1 iterator result=null releases=0 join=57c6fe6")
                return
        else:
            raise AssertionError(i.mnemonic)
    raise AssertionError("path exceeded bound")

prove(code, True)
# Perturb private input copies after authentication, then decode afresh.
for pc, field, reason in [(0x57c6987, "imm_offset", "root not initialized empty"),
                          (0x57c6993, "imm_offset", "length not initialized empty"),
                          (0x57c6fd4, "disp_offset", "wrong scratch address")]:
    data = bytearray(bodies[CORE])
    data[pc-CORE+getattr(code[pc], field)] ^= 1
    altered = code | decode(CORE, bytes(data))
    try:
        prove(altered)
    except AssertionError as error:
        assert str(error) == reason
        print(f"reject {pc:x} {altered[pc].bytes.hex()} {reason}")
    else:
        raise AssertionError("accepted corrupt input")

# The caller-side facts still hold. Change only the iterator's None result.
pc = 0x51df58e
data = bytearray(bodies[NEXT])
data[pc-NEXT+code[pc].imm_offset] ^= 1
altered = code | decode(NEXT, bytes(data))
try:
    prove(altered)
except AssertionError as error:
    assert str(error) == "entered nonempty arm"
    print(f"reject {pc:x} {altered[pc].bytes.hex()} {error}")
else:
    raise AssertionError("accepted non-null iterator result")
