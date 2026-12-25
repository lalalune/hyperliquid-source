"""RE-005 nested result, client and status error records, static only."""
import sys
from pathlib import Path
import struct
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rpc-tag-output"))
from chain import check, parents, decode, render, img, md

result = (0x93c428, 156, 0x451270, 1)
client = (0x93c560, 17, 0x451c60, 6)
status = (0x917481, 52, 0x451270, 1)
fixtures = []
for prefix, fields in [(b'\0', result), (b'\0\1', client)]:
    for raw, found in [(bytes([fields[-1]+1]), fields[-1]+1),
                       (b'\xfb\xfa\x00', 250), (b'\xfc'*5, 0xfcfcfcfc),
                       (b'\xfc\xff\xff\xff\xff', 0xffffffff)]:
        fixtures.append((1, prefix+raw+b'\x55', found, *fields))
for tag in (2, 250, 251, 252, 253, 254, 255):
    fixtures.append((1, bytes([2,tag,0,0,0,0]), tag, *status))
check(fixtures, [parents[1]])

# Decode RIP references from the confirmed FDE, including both shuffle lanes.
for site, pool, size in [(0x5aaca3c, 0x450660, 156), (0x5aacb3e, 0x451730, 17)]:
    off = img.offset(site)
    op = next(md.disasm(img.blob[off:off+15], site))
    assert op.mnemonic == "shufpd" and op.operands[2].imm == 2
    assert site+op.size+op.operands[1].mem.disp == pool
    data = img.blob[img.offset(pool):img.offset(pool)+16]
    assert struct.unpack_from("<Q", data, 8)[0] == size
    print("length", hex(site), hex(pool), data.hex(), size)

# Complete one-byte invalid ranges. Compare compact writes and cursor for
# each, including suffixes that would form valid extended integers.
rows, traces = [], []
for prefix, first, last, charge in [(b'\0', 2, 250, 8), (b'\0\1', 7, 250, 12),
                                    (b'\2', 2, 255, 5)]:
    for n in range(first, last+1):
        wire = prefix + bytes([n,1,0,0,0])
        left, charged, error = decode(1, wire)
        assert (left, charged, error[0], int.from_bytes(error[4:8],"little")) == (4,charge,5,n)
        rc, writes = render(error,0,0)
        assert rc == 0
        rows.append(f"1 {wire.hex()} 0 0")
        traces.append(f"4 {charge} 0 {','.join(writes)}")
        print("sweep",wire.hex(),error.hex(),left,charged)
    altered = error[:1]+b'\xaa\xbb\xcc'+error[4:]
    for mode in range(4):
        assert render(error,mode,0) == render(altered,mode,0)
    print("inactive",prefix.hex(),error[1:4].hex(),altered[1:4].hex())
for path in sys.argv[1:]:
    rust = subprocess.check_output([path], input='\n'.join(rows)+'\n', text=True)
    assert rust.splitlines() == traces
    print("compact matched",len(rows))

# Point Result bounds to client, client to Result. Shorten status name.
for wire, va, new in [(b'\0\2',0x5aaca48,0x451c60-(0x5aaca45+7)),
                      (b'\0\1\7',0x5aacb4a,0x451270-(0x5aacb47+7)),
                      (b'\2\xff',0x5aac846,51)]:
    patch = {va+i:b for i,b in enumerate(struct.pack("<i",new))}
    original = decode(1,wire)[2]
    changed = decode(1,wire,patch)[2]
    assert render(original,0,0) != render(changed,0,0)
    print("rejected",wire.hex(),hex(va),original.hex(),changed.hex())
