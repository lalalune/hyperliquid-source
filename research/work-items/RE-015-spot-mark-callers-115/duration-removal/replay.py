"""Static removal CFG and differential against independent Rust. No node execution."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import decode, validate, code, text

assert __debug__
remove, collect, tree = 0x3ce7650, 0x3dac1e0, 0x3902270
edges = [(0x366e7a0,0x366eb77,remove),(0x366f900,0x366fae6,remove),
         (0x38ba5d0,0x38bac82,remove),(0x3cc83c0,0x3cc8483,collect),
         (remove,0x3ce7677,tree),(remove,0x3ce7844,collect)]
seen = []
for match in re.finditer(b'[\xe8\xe9]',code[:-4]):
    site = text['address']+match.start()
    dst = site+5+struct.unpack_from('<i',code,match.start()+1)[0]
    if dst in (remove,collect,tree):
        seen.append((site,dst))
assert seen == [(s,d) for _,s,d in edges]
ins = {}
for start in dict.fromkeys([a for a,_,_ in edges]+[tree,collect]):
    body = decode(start)
    ins.update((i.address,i) for i in body)
    for a,s,d in edges:
        if a == start:
            validate(body,d,[s-a])
    for i in body:
        if start in (remove,tree,collect) or any(s-64<=i.address<=s+8 for _,s,_ in edges):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    if start == tree:
        validate(body,0x35bf930,[0x29])
        validate(body,0x35bb810,[0x69])
    elif start == remove:
        validate(body,0x45511c0,[0x4e])
        validate(body,0x457b890,[0x106])
    elif start == collect:
        validate(body,0x39109c0,[0x126,0x1e6,0x255,0x286,0x2d6])

assert ins[0x366fad5].operands[-1].imm == ins[0x366eb63].operands[-1].imm == 0x78
assert ins[0x3ce766c].mnemonic == 'jno'
assert ins[0x3ce767c].disp == ins[0x3ce78e9].disp == 24
assert ins[0x3ce768d].operands[0].imm == 0x3ce77ba
limit = ins[0x3ce77ba].operands[-1].imm
assert limit == 31 and ins[0x3ce77be].mnemonic == 'ja'
assert ins[0x3ce77be].operands[0].imm == 0x3ce78ed
assert ins[0x3ce78dd].disp == 16 and ins[0x3ce78dd].operands[-1].imm == 0
assert ins[0x3dac32b].disp == 0x160 and ins[0x3dac399].operands[-1].imm == 48
assert ins[0x3902300].mnemonic == 'dec' and ins[0x3902300].disp == 16
assert ins[0x3902287].operands[0].imm == ins[0x39022a3].operands[0].imm == 0x3902387


def vectors():
    # Compact entries use the stores documented by duration-tree-wire.
    for n in range(66):
        rows = []
        for i in range(n):
            if i < 2:
                key = [b's\xaausdtUsdcPx',b's\xa8nativePx'][i]
            else:
                num,kind = divmod(i-2,3)
                key = b'p\x92'+bytes([num])+[b'\xa4Spot',b'\xa4Mark',b'\xacExternalPerp'][kind]
            rows.append(b'\x92\x81\xa1'+key+b'\x93\xcb'+struct.pack('>d',i)+b'\xc0\xc0')
        for mode in range(3):
            for index in range(n+1):
                remaining = rows[:index]+rows[index+1:]
                size = len(remaining)
                header = bytes([0x90+size]) if size < 16 else b'\xdc'+size.to_bytes(2,'big')
                yield (n,mode,index),bytes([mode == 0 and size > limit,index if index<n else 255])+header+b''.join(remaining)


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
for count, (case,expected) in enumerate(vectors(),1):
    got = actual[offset:offset+len(expected)]
    assert got == expected,case
    for pos in (0,1,-1):
        bad = bytearray(got)
        bad[pos] ^= 1
        assert bad != expected
    if case[0] in (0,31,32,33) and case[2] in (0,case[0]):
        print(case,got[:30].hex(),sha256(got).hexdigest())
    offset += len(expected)
assert offset == len(actual)
print('PASS builds 2 cases',count,'rejected',3*count,'bytes',offset,sha256(actual).hexdigest())


def collector():
    with tempfile.TemporaryDirectory(dir='work') as folder:
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj',
                        '-Ccodegen-units=16','-Cllvm-args=-inline-threshold=250',
                        '--out-dir',folder,str(here/'collect.rs')],check=True)
        found = []
        for obj in sorted(Path(folder).glob('*.o')):
            for row in subprocess.check_output(['objdump','-h',obj],text=True).splitlines():
                fields = row.split()
                if not fields or not fields[0].isdigit() or not fields[1].startswith('.text.') or '9from_iter17' not in fields[1]:
                    continue
                n,pos = int(fields[2],16),int(fields[5],16)
                raw = obj.read_bytes()[pos:pos+n]
                assert len(raw) == n
                print(obj.name,fields[1],pos,n,sha256(raw).hexdigest())
                print(raw.hex())
                rel = subprocess.check_output(['objdump','-r','-j',fields[1],obj],text=True)
                for line in rel.splitlines():
                    if 'R_X86_64' in line:
                        print(line.rstrip())
                found.append(raw)
        result, = found
        return result


candidate = collector()
assert candidate == collector()
target = b''.join(i.bytes for i in ins.values() if collect <= i.address < 0x3dac4d1)
assert len(candidate) != len(target) == 753
print('extent mismatch',len(candidate),len(target),sha256(target).hexdigest())
