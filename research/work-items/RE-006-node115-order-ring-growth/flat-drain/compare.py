"""Bind the flat drain calls and compare alloc's full wrapped move."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

import book_insert_ring_115 as b
import capstone

w = Path(sys.argv[1])
image = b.load_image()
print(b.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
move = 0x5817e50
for start, end, spans, calls in [
    (0x518e690, 0x518f039, [(0x518e6eb,0x518e6f5),(0x518e8ae,0x518e8c8),
      (0x518e99c,0x518ea03),(0x518ea9c,0x518eaa5),(0x518eb70,0x518ebdc)],
     {0x518e9c8:0x4de02d0,0x518ebd2:0x4da8860}),
    (0x4de02d0, 0x4de0535, [(0x4de02e1,0x4de02ef),(0x4de02ff,0x4de031c),
      (0x4de0378,0x4de03ed),(0x4de04c2,0x4de0516)],{0x4de037b:0x57fa600,0x4de04fc:move}),
    (0x4da8860, 0x4da8a00, [(0x4da886f,0x4da8879),(0x4da8908,0x4da89c1)],{0x4da8994:move}),
    (move,0x5818125,[(move,0x5818125)],{}),
]:
    assert image.exact_fde(start) == (start,end)
    off = image.offset(start)
    raw = image.blob[off:off+end-start]
    ops = {i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in ops.values()) == len(raw)
    print("FDE",hex(start),hex(end),"file",hex(off))
    for i in ops.values():
        if any(a <= i.address < z for a,z in spans):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    for site,dest in calls.items():
        assert ops[site].mnemonic == "call" and ops[site].operands[0].imm == dest

obj = str(w/"1.o")
sym, = [line.split() for line in subprocess.check_output(
    ["objdump","-t",obj],text=True).splitlines() if " F " in line and "wrap_copy" in line]
assert int(sym[0],16)==0 and int(sym[-2],16)==len(raw)
rel = subprocess.check_output(["objdump","-r","-j",sym[3],obj],text=True)
print(rel.strip())
slots = []
for line in rel.splitlines():
    if "R_X86" in line:
        address, kind, symbol = line.split()
        assert (kind,symbol)==("R_X86_64_GOTPCREL","memmove-0x0000000000000004")
        slots.append(int(address,16))
assert len(slots)==9
assert slots == [i.address-start+i.disp_offset for i in ops.values()
                 if "rip" in i.op_str and i.disp_size==4]
got = 0x64df568
dynamic, = [l for l in subprocess.check_output(
    ["readelf","-Wr","artifacts/node/115/hl-node"],text=True).splitlines()
    if l.startswith(f"{got:016x} ")]
print(dynamic)
assert "R_X86_64_GLOB_DAT" in dynamic and "memmove@GLIBC_2.2.5 + 0" in dynamic
body = (w/"1.raw").read_bytes()
print("compiled",body.hex())
assert len(body)==len(raw)
linked = bytearray(body)
for at in slots:
    assert body[at:at+4]==bytes(4)
    struct.pack_into("<i",linked,at,got-(start+at+4))
assert linked==raw
for at in [0]+slots:
    bad = linked.copy()
    bad[at] ^= 1
    assert bad!=raw
print(json.dumps(dict(start=start,end=end,target=sha256(raw).hexdigest(),
    source=sha256(body).hexdigest(),raw_equal=sum(x==y for x,y in zip(raw,body)),
    relocated_equal=len(linked),got=got,offsets=slots,controls=10)))
