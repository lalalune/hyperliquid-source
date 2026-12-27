"""MIT. Run from repository root with the field probe output on stdin."""
import hashlib
import mmap
import struct
import sys
from pathlib import Path

import capstone

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise SystemExit("assertions required")
with Path("artifacts/node/115/hl-node").open("rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert hashlib.sha256(elf).hexdigest() == SHA
print("RE-009 #11359 Linux x86-64 #115", SHA)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def unpack(fmt, offset):
    return struct.unpack_from("<" + fmt, elf, offset)


def extent(start, stop):
    # .eh_frame_hdr datarel sdata4 pairs, then pcrel sdata4 initial PC
    h = 0xb9ea40
    assert elf[h:h+4].hex() == "011b033b"
    lo, hi = 0, unpack("I", h+8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        pc, rel = unpack("ii", h+12+8*mid)
        if h+pc == start:
            break
        if h+pc < start:
            lo = mid+1
        else:
            hi = mid
    else:
        raise ValueError(hex(start))
    off = h+rel
    size, cie, delta, length = unpack("IIiI", off)
    assert size >= 12 and cie and start == off+8+delta and stop == start+length
    body = elf[start-4096:stop-4096]
    print("FDE", hex(off), hex(start), hex(stop), hashlib.sha256(body).hexdigest())


for bounds in [(0x30d1c60, 0x30d3ee7), (0x3040cb0, 0x3040da7),
               (0x3482410, 0x34826c9), (0x421d2c0, 0x421d729),
               (0x30410d0, 0x3041195), (0x3043ef0, 0x3043fdd),
               (0x3040770, 0x304085d), (0x3044cd0, 0x3044dbd)]:
    extent(*bounds)

ins = {}


def window(a, b):
    for i in md.disasm(elf[a-4096:b-4096], a):
        assert i.address == a
        ins[a] = i
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        a += i.size
    assert a == b


for a, b in [(0x421d688, 0x421d6a5), (0x30d389a, 0x30d39c1),
             (0x30d3b46, 0x30d3c5a), (0x3044d1e, 0x3044d2f), (0x30d3c68, 0x30d3c6c),
             (0x30d3d26, 0x30d3d50), (0x3040cb0, 0x3040da7),
             (0x3482410, 0x348243c), (0x3482549, 0x3482556),
             (0x3482640, 0x348264e)]:
    window(a, b)


def op(a):
    return ins[a].operands[-1]


def rip(a):
    return a + ins[a].size + op(a).mem.disp


name = rip(0x421d68c)
assert elf[name:name+op(0x421d698).imm] == b"use_system_nonce"
calls = [op(a).imm for a, i in ins.items()
         if 0x30d38e6 <= a <= 0x30d3bb7 and i.mnemonic == "call"]
assert calls == [0x30410d0, *([0x3043ef0]*3), 0x3040770, 0x3040cb0, 0x3044cd0]
for a in sorted(set(calls) - {0x3040cb0}):
    window(a+8, a+20)
    assert ins[a+15].mnemonic == "dec" and ins[a+17].op_str == "dword ptr [rsi + 8], eax"
slot_index = -op(0x30d389a).mem.disp + calls.index(0x3040cb0)
assert slot_index == 11
assert op(0x3044cdd).imm == 0x3044d1e and op(0x3044d26).imm == 9
assert ins[0x3040d15].op_str == "eax, eax" and op(0x3040d17).imm == 0x3040d6f
assert op(0x30d3c3e).imm == 2
slot = rip(0x3040d50)
records = [unpack("QQq", p) for p in range(0x6be8, 0x16a8b0, 24)
           if unpack("Q", p)[0] == slot]
assert records == [(0x64e2590, 8, 0x3482410)]
print("RELATIVE", hex(slot), hex(records[0][2]))
table = rip(0x3482425)
targets = [table + d for d in unpack("iii", table+4)]
assert targets == [0x3482640, 0x3482435, 0x3482549]
print("c1 c2 c3", *map(hex, targets))
assert op(0x3482640).imm == 2 and op(0x348254e).imm == 9
assert ins[targets[1]].op_str == "eax, eax" and ins[targets[1]].mnemonic == "xor"
assert op(0x3040cbd).imm == 0x3040cfe and op(0x3040cdf).imm == 0x3040d09
assert op(0x30d3bab).imm == 0x30d3c03 and op(0x30d3bd2).imm == 0x30d3c5a
lane = ins[0x30d3d4c].operands[0].mem.disp
offset = lane + ins[0x30d3d26].operands[0].mem.disp - op(0x30d3d44).mem.disp
assert offset == op(0x421d688).mem.disp == 0x78
mask = op(0x30d3c68).imm
absent = op(0x3040cfe).imm
assert absent == 0x209 and mask == 1
print("use_system_nonce", hex(name), "slot", slot_index, "offset", hex(offset))
expected = []
for n, data in [(11, [195]), (12, [194]), (12, [195]), (13, [195, 0]),
                (12, []), (12, [193])]:
    take = n > slot_index
    value = 0xa5
    if take and not data:
        result = "Err(Truncated)"
    elif take and data[0] == 0xc1:
        result = "Err(TypeMismatch)"
    else:
        raw = (absent >> 8 if not take else
               {0xc2: 0, 0xc3: op(targets[2]).imm}[data[0]])
        value = raw & mask
        result = "Ok(true)" if value else "Ok(false)"
    text = "[" + ", ".join(f"{v:02x}" for v in data) + "]"
    expected.append(f"{n} {text} {result} {n-slot_index-int(take)} "
                    f"{int(take and bool(data))} {value:02x}")
actual = sys.stdin.read().splitlines()
assert actual == expected, (actual, expected)
print("count bytes result remaining consumed projected_byte (a5 untouched)")
print(*actual, sep="\n")
