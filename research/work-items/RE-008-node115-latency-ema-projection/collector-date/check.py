"""Place the date callback and compare three complete collect_str callers."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

assert __debug__
p = Path(__file__).parent
lib = runpy.run_path(str(p.parent/'collector-last-row/check.py'))
node, run, digest = (lib[k] for k in ('NODE','run','digest'))
date, clock = 0x5616480, 0x57a6f10
expected = lib['target'](date,date+15,[])
data = node.read_bytes()
for line in run('readelf','-rW',node).splitlines():
    if line.startswith('00000000064e1158 '):
        print(line)
        assert line.split()[2:]==['R_X86_64_RELATIVE','1628bc0']
        break
else:
    raise AssertionError('missing date slot')


def build(test):
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        flags = ['rustc','-O','--edition=2021']
        rlib = flags+['--crate-type=rlib','--out-dir',t,'--crate-name']
        run(*rlib,'num_traits','src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs',
            '--cfg','feature="std"')
        run(*rlib,'chrono','src/node115-base/vendor/chrono-0.4.38/src/lib.rs',
            '--extern',f'num_traits={t}/libnum_traits.rlib')
        probe = flags+['-L',f'dependency={t}','--extern',f'chrono={t}/libchrono.rlib',p/'probe.rs']
        obj = t/'probe.o'
        run(*probe,'--crate-type=lib','--emit=obj','-o',obj)
        run('objcopy','-O','binary','-j','.text.date',obj,t/'raw')
        row, = [l for l in run('objdump','-r','-j','.text.date',obj).splitlines() if 'R_X86' in l]
        if test:
            run(*probe,'--test','-o',t/'test')
            print(run(t/'test').split('finished in')[0].strip())
        return (t/'raw').read_bytes(),row


raw, row = build(True)
assert (raw,row)==build(False)
print(row)
off, kind, sym = row.split()
assert int(off,16)==11 and kind=='R_X86_64_GOTPCREL'
assert 'chrono..naive..date..NaiveDate' in sym and 'fmt..Debug' in sym
assert sym.endswith('-0x0000000000000004')


def compare(pc, source, target, fields):
    def place(body, wrong=None):
        result = bytearray(body)
        for offset,dest in fields.items():
            if body[offset:offset+4]!=bytes(4):
                return None
            struct.pack_into('<i',result,offset,dest+(offset==wrong)-pc-offset-4)
        return result
    print(hex(pc),'raw',source.hex(),digest(source))
    print('fields',[(i,hex(v)) for i,v in fields.items()])
    print('target',target.hex(),digest(target))
    assert place(source)==target
    for i in range(len(source)):
        bad = bytearray(source)
        bad[i]^=1
        assert place(bad)!=target
    assert all(place(source,i)!=target for i in fields)
    print('equal raw',sum(a==b for a,b in zip(source,target)),'placed',len(target),
          'rejected mutations',len(source),'wrong edges',len(fields))


compare(date,raw,expected,{11:0x64e1158})
prior = p.parents[1]/'RE-002-node115-revm-alloy-wave18-census'
source = (prior/'bodies.bin').read_bytes()[6285:6285+316]
assert digest(source)=='2ed607b56153eec1e5aa39eddf32dd78b97605419633f828954c8da0bcc06407'
relocs = json.loads((prior/'census.json').read_text(encoding="utf-8"))['windows'][594]['relocations']
callers = {0x4fcd720:(clock,0x649ff88),0x4fcd860:(clock,0x649ffd0),0x4fcd9a0:(date,0x649ff88)}
for line in run('readelf','-wf',node).splitlines():
    if ' FDE ' not in line:
        continue
    a,b = (int(v,16) for v in line.split('pc=')[1].split('..'))
    if a not in callers:
        continue
    print(line)
    assert b-a==316
    callback, table = callers.pop(a)
    fields = {83:callback,95:table,102:0x43b857,116:0x64df6f0,162:0x50f0580,
              198:0x5963a10,223:0x64e13c8,249:0x5963a10,262:0x91b2b3,
              269:0x649ffb8,280:0x64df770,298:0x50f0580,306:0x63f0a50,312:0x64df4c0}
    assert relocs==[dict(offset=k,width=4,type=t,addend=-4)
                    for k,t in zip(fields,[2,2,2,9,4,4,9,4,2,2,9,4,4,9])]
    body = data[a-4096:b-4096]
    for ins in lib['MD'].disasm(body,a):
        if ins.address-a in [80,92,99,114]:
            print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str)
    compare(a,source,body,fields)
assert not callers
