"""Offline duration tree differential. Only the independent Rust probe runs."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import decode, validate, label, code, text

assert __debug__
ins = {}
for start, sites in {
    0x35bf930: [0x35bf984,0x35bf996,0x35bf999,0x35bf9a6,0x35bf9ba,0x35bfa39],
    0x238a6a0: [0x238a874,0x238a87b,0x238a881],
    0x25d5e70: [0x25d5e91,0x25d6194,0x25d61d5,0x25d61eb,0x25d62a9],
    0x2e49310: [0x2e49362,0x2e49365,0x2e49367,0x2e49428],
    0x22096a0: [0x22097fe,0x2209893,0x2209898,0x220989b,0x22098af,0x22098b5],
    0x25e7c10: [0x25e7c20,0x25e7c29,0x25e7c2b,0x25e7c31],
}.items():
    body = decode(start)
    ins.update((i.address,i) for i in body)
    if start == 0x22096a0:
        validate(body,0x238a6a0,[0x1f3])
        validate(body,0x2288020,[0x17b,0x215])
    if start in (0x25d5e70,0x2e49310):
        validate(body,0x22096a0,[sites[-1]-start])
    for site in sites:
        i = ins[site]
        print(hex(site),i.bytes.hex(),i.mnemonic,i.op_str)

assert ins[0x35bf999].mnemonic == 'seta'
assert ins[0x35bf984].disp == ins[0x238a87b].operands[-1].imm == 0x160
assert ins[0x35bf9a6].disp == 0x161
assert ins[0x35bfa39].mnemonic == 'sub'
assert ins[0x22097fe].operands[0].imm == 0x2209890
label(0x459efc,b'pxdg')
label(0x45a06c,b'mpcg')


def read(va,n=1):
    pos = va-text['address']
    val = code[pos:pos+n]
    print(hex(va), val.hex())
    return val


fields = [read(0x25d61a5)+b'pxdg', read(0x2e49337)+read(0x2e4934c+ins[0x2e4934c].size-4,4)]
prefix = read(0x228805f)+read(0x25d6884)+read(0x25d689f)
scalar = read(0x25d68b3)
scalars = [scalar+read(0x2751d53)+read(0x2751d6a,8),
           scalar+read(0x2751d93)+read(0x2751daa,8)+read(0x2751dbb,2)]
pair = read(0x25d680e)+read(0x25d6830)+read(0x25ea05e)
kinds = [read(0x22e3873)+read(0x22e388b,4),read(0x22e383a)+read(0x22e3852,4),
         read(0x22e38ac)+read(0x22e38c3,8)+read(0x22e38d3,4)]
marker = read(0x2d4f142)
nil = read(0x2d4f24a)+read(0x226a3c8)


def imm(a):
    return ins[a].operands[-1].imm


def vectors():
    for n in (0,1,2,11,12,15,16,257,65535,65536):
        # Query minus stored variant, then scalar selector or unsigned qword and kind.
        keys = [(0,1-i,0,i) if i<2 else (1,2**63+1-(i-2)//3,i%3,i) for i in range(n)]
        keys.sort()
        small = n < imm(0x25e7c20)
        head = (bytes([imm(0x25e7c31)|n]) if n < imm(0x25e7c2b) else
                bytes([imm(0x25e7c29)^small])+n.to_bytes(2 if small else 4,'big'))
        for f,field in enumerate(fields):
            for named in (False,True):
                if not f and not n:
                    yield b'\0'
                    continue
                out = bytearray(b'\1'+(field if named else b'')+head)
                for tag,num,kind,index in keys:
                    key = pair+num.to_bytes(8,'big')+kinds[kind] if tag else scalars[index]
                    out += prefix+key+(b'\x83\xacerr_duration' if named else b'\x93')
                    out += marker+struct.pack('>d',index)
                    out += b'\xaefirst_err_time'+nil[:1]+b'\xadlast_err_time'+nil[1:] if named else nil
                yield out


src = Path('src/node115-spot-mark-codec/src/lib.rs')
print(subprocess.check_output(['rustc','--version'],text=True).strip(),sha256(src.read_bytes()).hexdigest())
def build():
    with tempfile.TemporaryDirectory(dir='work') as folder:
        lib = folder+'/libcodec.rlib'
        exe = folder+'/probe'
        flags = ['rustc','--edition=2021','-O']
        subprocess.run(flags+['--crate-name=node115_spot_mark_codec','--crate-type=rlib',
                              str(src),'-o',lib],check=True)
        subprocess.run(flags+[str(here/'probe.rs'),'--extern','node115_spot_mark_codec='+lib,
                              '-o',exe],check=True)
        return subprocess.check_output([exe])


actual = build()
assert actual == build()
offset = 0
for count, expected in enumerate(vectors(),1):
    got = actual[offset:offset+len(expected)]
    assert got == expected, (count,got[:100],expected[:100])
    bad = bytearray(got)
    bad[len(bad)//2] ^= 1
    assert bad != expected and got[:-1] != expected
    print(count,len(got),sha256(got).hexdigest(),got[:56].hex())
    offset += len(expected)
assert offset == len(actual)
print('PASS two builds, vectors, flips and truncations',count,offset,sha256(actual).hexdigest())
