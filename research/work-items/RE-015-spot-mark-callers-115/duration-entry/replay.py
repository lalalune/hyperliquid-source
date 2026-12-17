"""Check the two entry calls against node #115 without running it."""
from pathlib import Path
from hashlib import sha256
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import decode, validate

assert __debug__
entry, resolve, promote = 0x3cc83c0, 0x3f15c10, 0x387e760
ins = {}
for start, calls in [
    (0x366f900, [(entry,0x366fb10),(resolve,0x366fb18)]),
    (0x38ba5d0, [(entry,0x38bacbc),(resolve,0x38bacc9)]),
    (entry, [(0x3dac1e0,0x3cc8483),(0x45511c0,0x3cc850e),
             (promote,0x3cc855f),(0x35bf930,0x3cc869f)]),
    (resolve, [(0x4548aa0,0x3f15cb9),(0x3706d00,0x3f15cfa)]),
    (promote, [(0x3dcbe40,0x387e78c),(0x353a200,0x387e835),(0x4370010,0x387e8a3)])]:
    body = decode(start)
    for dst, site in calls:
        validate(body,dst,[site-start])
    for i in body:
        ins[i.address] = i
        if start in (entry,resolve,promote) or calls[0][1]-40 <= i.address <= calls[1][1]+48:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())


def imm(addr, mnemonic):
    assert ins[addr].mnemonic == mnemonic
    return ins[addr].operands[-1].imm


small = imm(0x3cc83ea,'cmp')
limit = imm(0x3cc851c,'cmp')
initial = imm(0x3f15c50,'movabs').to_bytes(8,'big')
assert (small,limit,initial) == (32,63,struct.pack('>d',10.))
assert ins[0x3cc83dd].disp == ins[0x3cc851c].disp == 24
assert ins[0x3cc83e7].mnemonic == 'seto' and ins[0x3cc83ee].mnemonic == 'setb'
assert imm(0x3cc83f6,'jne') == 0x3cc84f2
assert imm(0x3cc84ff,'je') == 0x3cc867b
assert imm(0x3cc8516,'je') == imm(0x3cc8521,'jbe') == 0x3cc85b6
assert imm(0x3cc85d1,'mov') == imm(0x3f15c6e,'cmp') == 2
assert imm(0x3cc874b,'mov') == imm(0x3f15c1d,'cmp') == 3
assert imm(0x3f15c5e,'mov') == imm(0x3f15c66,'mov') == 0
assert [ins[a].disp for a in (0x3f15c5e,0x3f15c66)] == [8,20]


def row(k, value):
    return b'\x92\x81\xa1p\x92'+(bytes([k]) if k<128 else bytes([204,k]))+b'\xa4Mark\x93\xcb'+struct.pack('>d',value)+b'\xc0\xc0'


def vectors():
    for n in range(66):
        rows = [row(2*i+1,i) for i in range(n)]
        for mode in range(3):
            for j in range(2*n+1):
                index, hit = divmod(j,2)
                tree = n>=small if mode==0 else not hit and n>limit
                before = struct.pack('>d',index) if hit else initial
                size = n+1-hit
                header = bytes([0x90+size]) if size<16 else b'\xdc'+size.to_bytes(2,'big')
                after = rows[:index]+[row(j,-1)]+rows[index+hit:]
                yield (n,mode,j),before+bytes([tree])+header+b''.join(after)


src = Path('src/node115-spot-mark-codec/src/lib.rs')
print("entry.rs",sha256(src.with_name("entry.rs").read_bytes()).hexdigest())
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
for count, (case,expected) in enumerate(vectors(),1):
    got = actual[offset:offset+len(expected)]
    assert got == expected,case
    for pos in (0,8,-1):
        bad = bytearray(got)
        bad[pos] ^= 1
        assert bad != expected
    if case[0] in (31,32,63,64) and case[2] in (0,1):
        print(case,got[:30].hex(),sha256(got).hexdigest())
    offset += len(expected)
assert offset == len(actual)
print('PASS builds 2 cases',count,'rejected',3*count,'bytes',offset,sha256(actual).hexdigest())
