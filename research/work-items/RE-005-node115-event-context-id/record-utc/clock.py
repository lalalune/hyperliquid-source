"""RE-010 #3914. Inspect the linked clock without running it."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys

from edges import node, exe, pair, read, dest, symbol, follow, built

assert __debug__
utc = "3Utc3now"
date = "25from_num_days_from_ce_opt"
now = "8Timespec3now"
sub = "8Timespec12sub_timespec"
root = Path(sys.argv[1]).parent
objects = sorted(root.glob("linked.chrono-*.o")) + sorted(root.glob("linked.std-*.o"))
relocs = subprocess.check_output(["objdump", "-r", *objects], text=True)


def compare(frame, va, size, key, count):
    block, = re.findall(r"RELOCATION RECORDS FOR \[\.text\.[^\n]*" + key +
                        r"[^\n]*\n(.*?)\n\n", relocs, re.S)
    print(block)
    fields = [int(x, 16) for x in re.findall(
        r"^([0-9a-f]+)\s+R_X86_64_(?:PC32|GOTPCREL|PLT32)\s+\S+-0x0000000000000004$",
        block, re.M)]
    assert len(fields) == count == block.count("R_X86_64_")
    assert len({i for f in fields for i in range(f, f+4) if i < size}) == count*4
    return dict(zip(fields, pair(frame, va, size, key, fields)))


def data(edge, n):
    a, b = edge
    x, y = read(node, a, n), read(exe, b, n)
    assert x == y and x != y[:-1] + bytes([y[-1] ^ 1])
    print("equal", hex(a), hex(b), n, hashlib.sha256(x).hexdigest())


def imported(elf, slot):
    sym, = [info >> 32 for addr, info, _ in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data())
        if addr == slot and info & 0xffffffff == 6]
    return elf.get_section_by_name(".dynsym").get_symbol(sym).name


for start, f in [(0x51fbe10,52), (0x51fc5d0,56), (0x51fc750,56)]:
    addr, n = symbol(f"log_{start:x}")
    slots = []
    for elf, pc in [(node,start), (exe,addr)]:
        buf = read(elf,pc,n)
        assert buf[f-2:f] == b"\xff\x15"
        slots.append(dest(pc,buf,f))
    assert slots[0] == 0x64e0990
    follow(slots,0x1629690,utc)
    built[slots[1]] ^= 1
    try:
        follow(slots,0x1629690,utc)
    except AssertionError:
        print("rejected changed UTC slot")
    else:
        raise AssertionError("changed slot accepted")
    built[slots[1]] ^= 1

u = compare(0xcbef58,0x1629690,261,utc,9)
d = compare(0xcbee04,0x1628f50,378,date,10)
s = compare(0xfe1950,0x5c84210,198,sub,5)
t = compare(0x13cc9e0,0x5c842e0,201,now,16)
assert u[16] == (0x5c842e0,symbol(now)[0])
assert u[60] == s[142] == (0x5c84210,symbol(sub)[0])
follow(u[164],0x1628f50,date)
follow(u[244],0x1680c30,"6result13unwrap_failed")
follow(u[257],0x1680c10,"6option13unwrap_failed")
data(u[216],29)
data(d[104],401)
data(d[270],400)
for f, name in [(15,"clock_gettime"), (99,"__errno_location")]:
    a,b = t[f]
    assert imported(node,a) == imported(exe,b) == name
    print("GLOB_DAT",hex(a),hex(b),name)
print("PASS 3 UTC edges, 4 bodies, 878/878 outside 40 fields, 830 data bytes, slot and data controls")
