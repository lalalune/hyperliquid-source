"""RE-002 #11388. Static ELF VA checks only. MIT."""
import hashlib
import io
import struct
import sys
import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
image = open("artifacts/node/115/hl-node", "rb").read()
digest = hashlib.sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #11388 #115", digest, sys.version.split()[0], capstone.__version__, elftools.__version__)
elf = ELFFile(io.BytesIO(image))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(va, n):
    off, = elf.address_offsets(va, n)
    return image[off:off+n]


def frame(fde, start, size, lsda):
    data = read(fde, 21)
    _, cie, delta, length, aug, pad = struct.unpack("<IIiIBi", data)
    assert fde+4-cie == 0x103d604 and aug == 4
    assert (fde+8+delta, length, fde+17+pad) == (start, size, lsda)
    body = read(start, size)
    print("FDE", hex(fde), data.hex(), hex(start), size, hashlib.sha256(body).hexdigest())
    ins = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    return ins


def show(ins, lo=0, hi=1 << 64):
    for a, i in ins.items():
        if lo <= a < hi:
            print(f"{a:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def check(ins, a, expected):
    i = ins[a]
    assert i.mnemonic+" "+i.op_str == expected, hex(a)


def reject(label, fn, *args):
    try:
        fn(*args)
    except AssertionError:
        print("rejected", label)
    else:
        raise ValueError(label)


poll = frame(0x116b71c, 0x2a1fd20, 8013, 0x250758)
drop = frame(0x1166968, 0x29ef330, 388, 0x24d1fc)
for lo, hi in [(0x2a1fed5, 0x2a1ff06), (0x2a200b4, 0x2a200c1), (0x2a21121, 0x2a2113d)]:
    show(poll, lo, hi)
show(drop)
calls = [a for a, i in poll.items() if i.mnemonic == "call" and i.op_str == "0x29ef330"]
assert calls == [0x2a200bc, 0x2a21138]
for a in calls:
    check(poll, a-8, "lea rdi, [rsp + 0xb0]")
check(poll, 0x2a1fef5, "mov byte ptr [rsp + 0xb0], 9")
check(poll, 0x2a1fefd, "inc r12")
check(poll, 0x2a1ff00, "jne 0x2a200b4")
check(poll, 0x2a21121, "cmp byte ptr [rsp + 0xb0], 0x25")
check(poll, 0x2a2112e, "je 0x2a2114e")
check(drop, 0x29ef335, "movzx eax, byte ptr [rdi]")
check(drop, 0x29ef338, "cmp rax, 0x23")
check(drop, 0x29ef33c, "ja 0x29ef428")
check(drop, 0x29ef349, "movsxd rax, dword ptr [rcx + rax*4]")
check(drop, 0x29ef34d, "add rax, rcx")
check(drop, 0x29ef350, "jmp rax")
lea = drop[0x29ef342]
base = lea.address+lea.size+lea.disp
assert base == 0x600f64
raw = read(base, 144)
print("table", hex(base), raw.hex())


def dispatch(buf):
    assert len(buf) == 144
    expected = {3: 0x29ef380, 15: 0x29ef372, 31: 0x29ef412, 34: 0x29ef3c2,
                **dict.fromkeys((21, 27, 29, 30), 0x29ef358)}
    out = []
    for tag, delta in enumerate(struct.unpack("<36i", buf)):
        dest = base+delta
        assert dest in drop and dest == expected.get(tag, 0x29ef352)
        out.append(dest)
    return out


targets = dispatch(raw)
for dest in sorted(set(targets)):
    print(hex(dest), [k for k, v in enumerate(targets) if v == dest])
assert targets[9] == 0x29ef352
assert [drop[a].mnemonic for a in range(0x29ef352, 0x29ef358) if a in drop] == ["pop"]*3+["ret"]
reject("tag 9 redirected to valid freeing arm", dispatch, raw[:36]+raw[84:88]+raw[40:])
reject("tag 35 missing", dispatch, raw[:-4])
reject("wrong poll extent", frame, 0x116b71c, 0x2a1fd20, 8012, 0x250758)


def sites(va, start, ins, kind):
    data = read(va, 512)
    cursor = 2

    def uleb():
        nonlocal cursor
        value = shift = 0
        while True:
            b = data[cursor]
            cursor += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    assert data[:2] == bytes([255, kind])
    if kind == 155:
        uleb()
    assert uleb() == 1
    n = uleb()
    end = cursor+n
    print("LSDA header and sites", hex(va), data[:end].hex())
    rows = []
    while cursor < end:
        pos, span, landing, action = (uleb() for _ in range(4))
        assert not landing or start+landing in ins
        rows.append((start+pos, start+pos+span, start+landing if landing else 0, action))
    assert cursor == end
    return rows


def route(rows, ins, a):
    i = ins[a]
    assert i.mnemonic == "call"
    row, = [r for r in rows if r[0] <= a+i.size-1 < r[1]]
    print("call", hex(a), "range/end/pad/action", *map(hex, row))
    return row[2:]


outer = sites(0x250758, 0x2a1fd20, poll, 155)
inner = sites(0x24d1fc, 0x29ef330, drop, 255)
for a, pad in zip(calls, [0x2a218d4, 0x2a2188b], strict=True):
    assert route(outer, poll, a) == (pad, 0)
for a, pad in [(0x29ef3be, 0x29ef47d), (0x29ef43b, 0x29ef47f)]:
    assert route(inner, drop, a) == (pad, 0)
check(drop, 0x29ef47d, "jmp 0x29ef47f")
