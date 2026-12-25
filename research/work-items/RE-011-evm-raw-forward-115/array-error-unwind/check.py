"""Static LSDA and cleanup edges for the RPC array position readers."""
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent / 'string-buffer-words/check.py'))
b = common['image']
short, long, inner = 0x1704680, 0x5c537a0, 0x1704360
common['inspect_target']([
    (short, 0x17046ac, 'f90490fce75a028e4d5390f91866b54c5d214d2baf644b3bfca8a6d6c0234aa3'),
    (inner, 0x170442e, '58ebdbeb097e73daf030b8e44aee5a3fd130eda7819a890fbb65ca17c2f56e75'),
    (long, 0x5c53892, '4057431871158f242da0e63e76ae75a0362252022f67ad21b8ef7340d9a5691d')
], 0x16ffcd3, {0x64df4a0:0x635de30, 0x64efa28:0x5cad7b0,
               0x64df4c0:0x1680cab, 0x64df520:0x1681da0, 0x64e0b08:0x5c54800})


def relative(off):
    return off + struct.unpack_from('<i', b, off)[0]


def edge(va, opcode, dest):
    p = va - 4096
    assert b[p:p+len(opcode)] == opcode
    assert relative(p+len(opcode)) + 4100 == dest
    print(hex(va), b[p:p+len(opcode)+4].hex(), hex(dest))


def decode(raw):
    data = iter(raw)
    def uleb():
        value = shift = 0
        while True:
            byte = next(data)
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7
    rows = []
    while data.__length_hint__():
        rows.append(tuple(uleb() for _ in range(4)))
    return rows


def table(fde, va, size, expected):
    f = 0xca6ed8 + fde
    assert f + 4 - struct.unpack_from('<I', b, f+4)[0] == cie
    assert relative(f+8) == va and struct.unpack_from('<I', b, f+12)[0] == size
    assert b[f+16] == 4
    lsda = relative(f+17)
    assert 0x16c2c0 <= lsda < 0x4303f4
    assert b[lsda] == 255
    start = lsda+2
    if b[lsda+1] == 155:
        types = start+1+b[start]
        start += 1
        assert b[types] == 0
        types += 1
    else:
        assert b[lsda+1] == 255
        types = None
    assert b[start] == 1
    end = start+2+b[start+1]
    if types:
        assert b[end:end+2] == bytes([127,0])
    raw = b[start+2:end]
    print('FDE',hex(va),b[f:f+21].hex(),'LSDA',hex(lsda),b[lsda:types or end].hex())
    assert decode(raw) == expected
    for off,n,pad,action in expected:
        assert off+n <= size and pad < size
        print(hex(va+off), hex(va+off+n), hex(va+pad) if pad else '-', action)
    bad = bytearray(raw)
    bad[2] ^= 1
    assert decode(bad) != expected
    print('rejected first landing offset mutation')
    return b[lsda:types or end]


cie = 0xca6ed8 + 0x39672c
print('CIE',hex(cie),b[cie:cie+32].hex())
assert b[cie+8:cie+19] == bytes.fromhex('017a504c5200017810079b')
assert relative(cie+19) == 0x64efa28 and b[cie+23:cie+25] == b'\x1b\x1b'
call, got = b'\xe8', b'\xff\x15'
pairs = {}
for fde,va,drop,advance in [(0x3d0b00,0x16ffc80,short,True),(0x723be8,0x5c50df0,long,True),
                            (0x3d0b30,0x17009c0,short,False),(0x723c18,0x5c52670,long,False)]:
    rows = ([(35,8,77,0),(43,19,0,0),(62,13,77,0),(80,8,96,1),(88,14,0,0)]
            if advance else [(19,8,46,0),(27,22,0,0),(49,8,65,1),(57,14,0,0)])
    size = 102 if advance else 71
    raw = table(fde,va,size,rows)
    assert pairs.setdefault(advance,raw) == raw
    edge(va+rows[0][0]+3,call,0x5c56920)
    edge(va+(56 if advance else 40),b'\xff\x25',0x64e0b08)
    if advance:
        edge(va+69,got,0x64df520)
    pad = va+rows[0][2]
    assert b[pad-4096:pad-4090] == bytes.fromhex('4989c64889df')
    edge(pad+6,call,drop)
    edge(pad+14,call,0x63f0a50)
    edge(pad+19,got,0x64df4c0)

edge(short+17,b'\xe9',inner)
edge(short+37,b'\xff\x25',0x64df4a0)
for fde,va,size,off,pad in [(0x3d12c8,inner,206,59,135),(0x723da8,long,242,68,171)]:
    table(fde,va,size,[(off,5,pad,0),(off+5,size-off-5,0,0)])
    assert b[va+off-4096:va+off+5-4096] == bytes.fromhex('4c89f7ffd0')
    edge(va+off+43,got,0x64df4a0)
    edge(va+pad+41,got,0x64df4a0)
    edge(va+pad+57,got,0x64df4a0)
    edge(va+pad+66,call,0x63f0a50)
    edge(va+(129 if va==inner else 153),b'\xff\x25',0x64df4a0)
edge(0x63f0a50,b'\xff\x25',0x64ee178)
line, = [line for line in subprocess.check_output(['readelf','-rW',common['node']],text=True).splitlines()
         if line.startswith('00000000064ee178 ')]
assert 'R_X86_64_JUMP_SLOT' in line and '_Unwind_Resume@' in line
print(line)
print('6 LSDAs, 22 call-site rows, 2 identical reader pairs')
