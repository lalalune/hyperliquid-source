"""RE-001 #18119. Offline from repository root. MIT."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import capstone as cs

elf = Path("artifacts/node/115/hl-node")
data = bytearray(elf.read_bytes())
digest = sha256(data).hexdigest()
if not (__debug__ and digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
if not __debug__:
    raise RuntimeError("run without -O")
print("RE-001 Linux x86-64 #115", digest)
fde = {}
rel = {}
for flag in ("-wf", "-rW"):
    for line in subprocess.check_output(["readelf", flag, elf], text=True).splitlines():
        if " FDE " in line and "pc=" in line:
            a, b = (int(x, 16) for x in line.split("pc=")[1].split(".."))
            fde[a] = b
        if " R_X86_64_RELATIVE " in line:
            fields = line.split()
            rel[int(fields[0], 16)] = int(fields[-1], 16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def code(a, b):
    return data[a-4096:b-4096]


def body(a):
    b = fde[a]
    raw = code(a, b)
    ins = {i.address: i for i in md.disasm(raw, a)}
    if not (sum(i.size for i in ins.values()) == b-a):
        raise AssertionError()
    print("FDE", hex(a), hex(b), len(raw), len(ins), sha256(raw).hexdigest())
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def rip(i):
    if not (any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands)):
        raise AssertionError()
    return i.address+i.size+i.disp


def slot(table, index):
    return table+struct.unpack_from("<i", data, table+4*index)[0]


def check(root, arms):
    for n, (base, fmt, name) in enumerate(((0x1fb81e0, 0x2773a70, b"Limits"),
                                           (0x1fbb8d0, 0x2773bd0, b"Status"))):
        arm = arms[n]
        entry = slot(rip(root[0x273ec46]), 32+6*n)
        call = root[entry+8]
        if not (call.mnemonic == "call" and call.operands[0].imm == base):
            raise AssertionError()
        show(call)
        vtable = rip(arm[base+0x42])
        if not (rel[vtable+24] == fmt):
            raise AssertionError()
        print("RELATIVE", hex(vtable+24), hex(fmt))
        formatter = body(fmt)
        addr = rip(formatter[fmt+11])
        literal = data[addr:addr+formatter[fmt+18].operands[1].imm]
        print(hex(addr), literal)
        if not (literal == b"struct variant NodeInfoRequest::PerpDex"+name):
            raise AssertionError()
        for off, count in ((0x17, 22), (0x29b, 15)):
            table = rip(arm[base+off])
            targets = [slot(table, j) for j in range(count)]
            if not (all(t in arm for t in targets)):
                raise AssertionError()
            if off == 0x17:
                if not (targets[21] == base+0x162):
                    raise AssertionError()
            print(hex(table), data[table:table+4*count].hex(),
                  [hex(t-base) for t in targets])
            if n:
                other = rip(arms[0][0x1fb81e0+off])
                if not (all(t-base == slot(other, j)-0x1fb81e0 for j, t in enumerate(targets))):
                    raise AssertionError()
        if not (rip(arm[base+0x5a6]) == 0x5e5560 and data[0x5e5560:0x5e5563] == b"dex"):
            raise AssertionError()
        if not (rip(arm[base+0x5de]) == 0x4325c4 and data[0x4325c4:0x4325d4] == b"\x0fmissing field `"):
            raise AssertionError()
        if not (arm[base+0x59b].mnemonic == "jne"):
            raise AssertionError()
        if not (arm[base+0x624].disp == -23+6*n):
            raise AssertionError()
    calls = same = 0
    for x, y in zip(*[a.values() for a in arms], strict=True):
        if not (y.address-x.address == 0x36f0 and x.size == y.size):
            raise AssertionError()
        same += sum(a == b for a, b in zip(x.bytes, y.bytes))
        if x.mnemonic == "call":
            if not (y.mnemonic == "call"):
                raise AssertionError()
            def resolve(i):
                return i.operands[0].imm if i.operands[0].type == cs.CS_OP_IMM else rel[rip(i)]
            pair = resolve(x), resolve(y)
            if pair[0] != pair[1]:
                if not (pair == {0x1fb8302: (0x271bee0, 0x2721f00),
                                0x1fb8328: (0x2709fe0, 0x270b8c0),
                                0x1fb898c: (0x27174b0, 0x2714fd0)}[x.address]):
                    raise AssertionError()
            else:
                calls += 1
            print("call", *map(hex, pair))
        elif x.bytes != y.bytes:
            if not (x.mnemonic == y.mnemonic == "lea"):
                raise AssertionError()
            if x.address not in (0x1fb86bc, 0x1fb8804):
                print("references", hex(rip(x)), hex(rip(y)))
        else:
            continue
        show(x)
        show(y)
    print("same target calls", calls, "equal bytes", same, "/", 0xa7c)


if __name__ == "__main__":
    root = body(0x273ebc0)
    arms = [body(a) for a in (0x1fb81e0, 0x1fbb8d0)]
    for i in root.values():
        if 0x273ec43 <= i.address <= 0x273ec54 or i.address in (0x273f19a, 0x273f2bc):
            show(i)
    check(root, arms)
    for arm in arms:
        for a, i in arm.items():
            pos = a-next(iter(arm))
            if any(lo <= pos < hi for lo, hi in [(0x162, 0x218), (0x280, 0x2d3),
                                                  (0x317, 0x475), (0x58a, 0x64d)]):
                show(i)
    import contextlib
    import io
    for offset in (0x5f46ac+32*4, 0x5d9328+21*4, 0x5e5560, 0x1fb877c-4096,
                   0x1fbbce6-4096, 0x1fbbef7-4096):
        data[offset] ^= 1
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                check(root, [body(a) for a in (0x1fb81e0, 0x1fbb8d0)])
        except (AssertionError, KeyError):
            print("rejected file offset", hex(offset))
        else:
            raise AssertionError(hex(offset))
        data[offset] ^= 1
