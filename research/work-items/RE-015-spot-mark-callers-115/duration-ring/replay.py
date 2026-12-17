"""Offline #115 physical ring -> duration field, no target execution."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent / 'duration-owners'))
from replay import data, decode, text, label, validate

assert __debug__
ins = {}
for va in (0x25d5e70, 0x2e49310, 0x22096a0, 0x25e7c10, 0x25eab50, 0x227e1b0):
    body = decode(va)
    for i in body:
        ins[i.address] = i
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    if va == 0x22096a0:
        validate(body, 0x2288020, [0x17b, 0x215])
        validate(body, 0x25e7c10, [0xa9])
        validate(body, 0x227e1b0, [0x2d0])
    if va == 0x25e7c10:
        validate(body, 0x25eab50, [0x2d])
    if va in (0x25d5e70, 0x2e49310):
        validate(body, 0x22096a0, [0x439 if va == 0x25d5e70 else 0x118])


def raw(va, n):
    off = va-text['address']+text['offset']
    return data[off:off+n]


def imm(va):
    return ins[va].operands[-1].imm


p = 0x25d61b8
addr = p+ins[p].size+ins[p].disp
label(addr, b'pxdg')
names = (bytes([imm(0x25d61a1)])+data[addr:addr+4],
         bytes([imm(0x2e49333)])+imm(0x2e4934c).to_bytes(4,'little'))
assert names == (b'\xa4pxdg', b'\xa4mpcg')
stride = ins[0x2209879].disp
inv = imm(0x22096d0)
mask = 2**64-1
assert stride == 48 and (inv*3 & mask) == 1
assert ins[0x2209885].disp == 16
assert ins[0x220984d].disp == 24 and ins[0x2209852].disp == 8
assert imm(0x25d6194) == 0x25d62b5 and imm(0x2e49393) == 0x2e493bf
assert ins[0x25e7c6d].mnemonic == 'rol' and imm(0x25e7c6d) == 8
assert ins[0x25e7c8c].mnemonic == 'bswap'
assert ins[0x25e7c26].mnemonic == 'setb'
prefix = b''.join(raw(a, 1) for a in (0x228805f,0x25d6884,0x25d689f,0x25d68b3,0x2751d53))
prefix += raw(0x2751d6a,8)
assert prefix == b'\x92\x81\xa1s\xa8nativePx'


def header(n):
    if n < imm(0x25e7c2b):
        return bytes([imm(0x25e7c31) | n])
    small = n < imm(0x25e7c20)
    return bytes([imm(0x25e7c29) ^ small])+n.to_bytes(2 if small else 4,'big')


def vectors():
    for cap in [*range(9),15,16,65535,65536]:
        for head in range(max(cap,1)) if cap <= 8 else [cap-1]:
            for length in range(cap+1) if cap <= 8 else [cap]:
                first = min(cap, head+length)
                spans = [(head*stride, first*stride),(0,max(0,length-(cap-head))*stride)]
                n = sum((((b-a)>>4)*inv)&mask for a,b in spans)
                assert n == length
                for field in range(2):
                    for named in (False,True):
                        if not n and not field:
                            yield b'\0'
                            continue
                        out = bytearray(b'\1'+(names[field] if named else b'')+header(n))
                        for a,b in spans:
                            for pos in range(a,b,stride):
                                out += prefix
                                out += b'\x83\xacerr_duration' if named else b'\x93'
                                out += b'\xcb'+struct.pack('>d',pos//stride)
                                out += b'\xaefirst_err_time\xc0\xadlast_err_time\xc0' if named else b'\xc0\xc0'
                        yield out


src = Path('src/node115-spot-mark-codec/src/lib.rs')
print(subprocess.check_output(['rustc','--version'],text=True).strip(), sha256(src.read_bytes()).hexdigest())
with tempfile.TemporaryDirectory(dir='work') as folder:
    lib = folder+'/libcodec.rlib'
    exe = folder+'/probe'
    flags = ['rustc','--edition=2021','-O']
    subprocess.run(flags+['--crate-name=node115_spot_mark_codec','--crate-type=rlib',
                          str(src),'-o',lib],check=True)
    subprocess.run(flags+[str(packet/'probe.rs'),'--extern','node115_spot_mark_codec='+lib,
                          '-o',exe],check=True)
    actual = subprocess.check_output([exe])
offset = 0
for count, expected in enumerate(vectors(),1):
    got = actual[offset:offset+len(expected)]
    assert got == expected, count
    bad = bytearray(got)
    bad[len(bad)//2] ^= 1
    assert bad != expected
    if count <= 4 or len(got)>1000000:
        print('sample', count, len(got), got[:36].hex())
    offset += len(expected)
assert offset == len(actual)
print('PASS vectors including presence byte, flips rejected',count,offset,sha256(actual).hexdigest())
