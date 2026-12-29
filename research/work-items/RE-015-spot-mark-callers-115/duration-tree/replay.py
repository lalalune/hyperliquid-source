"""Compare whole registered alloc bodies with independently checked placement data."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import subprocess
import sys
import tempfile

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent/'duration-owners'))
from replay import data, secs, decode, validate, rela, bounds

assert __debug__
cases = [
    (0x238a6a0, 0x642fbc0, 0x642e318, 0x22096a0, 0x2265670, 0x2288020),
    (0x37ce450, 0x646ebd8, 0x646aa60, 0x4135360, 0x4190f90, 0x41be5b0),
    (0x5140ab0, 0x64a3718, 0x64a2068, 0x528bbf0, 0x5299f70, 0x5319a20),
]
census = packet.parent.parent/'RE-002-node115-rust-tls-runtime-census'
records = {r['start']: r for r in json.loads((census/'census.json').read_text(encoding="utf-8"))['records']}
bodies = (census/'bodies.bin').read_bytes()


def read(va, n):
    s, = [s for s in secs if s['address'] <= va and va+n <= s['address']+s['size'] and s['address']]
    pos = s['offset']+va-s['address']
    return data[pos:pos+n]


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())


def build(folder):
    obj = folder+'/iter.o'
    subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','--emit=obj',
                    str(packet/'iter.rs'),'-o',obj],check=True)
    raw = Path(obj).read_bytes()
    listing = subprocess.check_output(['objdump','-h',obj],text=True)
    sections = {}
    for row in listing.splitlines():
        fields = row.split()
        if fields and fields[0].isdigit():
            off, size = int(fields[5],16), int(fields[2],16)
            sections[fields[1]] = raw[off:off+size]
    rel = subprocess.check_output(['objdump','-r',obj],text=True).splitlines()[4:9]
    print(*rel,sep='\n')
    names = [row.split()[-1].split('-')[0] for row in rel[1:]]
    assert names[1] == names[3] and names[1].endswith('option13unwrap_failed')
    code, = [v for k,v in sections.items() if k.startswith('.text._ZN108_')]
    return code, sections['.rodata.str1.1'], sections[names[0]], sections[names[2]]


for tool in ('rustc','objdump'):
    print(subprocess.check_output([tool,'--version'],text=True).splitlines()[0])
with tempfile.TemporaryDirectory(dir='work') as a, tempfile.TemporaryDirectory(dir='work') as b:
    fresh = build(a)
    assert fresh == build(b)
standalone, path, exhausted, invalid = fresh
print('standalone',len(standalone),standalone.hex())
assert len(standalone) == 522
assert path == read(0x43a956,95)+b'\0'
print('navigation',hex(0x43a956),path[:-1])
wanted = {a for row in cases for a in row[1:3]} | {0x64df830,0x64df730}
resolved = {}
for off in range(rela['offset'],rela['offset']+rela['size'],24):
    addr, kind, dest = struct.unpack_from('<QQq',data,off)
    if addr in wanted:
        assert kind == 8 and addr not in resolved
        resolved[addr] = dest
        print('RELATIVE',hex(off),hex(addr),hex(dest),data[off:off+24].hex())
assert resolved.keys() == wanted and resolved[0x64df830] == 0x1680c10
panic = decode(0x1680c10)
for i in panic:
    show(i)
msg, size, call = panic[-3:]
assert msg.address+msg.size+msg.disp == 0x46e992
assert call.address+call.size+call.disp == 0x64df730
reason = read(0x46e992,size.operands[-1].imm)
print('reason',reason)
assert reason == b'called `Option::unwrap()` on a `None` value'


def link(raw, va, rels, targets):
    buf = bytearray(raw)
    for r,dest in zip(rels, targets, strict=True):
        assert r['width']==4 and r['addend']==-4
        off = r['offset']
        assert buf[off:off+4] == bytes(4)
        struct.pack_into('<i',buf,off,dest+r['addend']-(va+off))
    return buf


for va, loc1, loc2, direct, stream, pair in cases:
    for start, site, sites in [(direct,0x1f3,[0x17b,0x215]),
                               (stream,0x208 if stream==0x5299f70 else 0x203,
                                [0x25e if stream==0x5299f70 else 0x24e])]:
        body = decode(start)
        validate(body,va,[site])
        validate(body,pair,sites)
        for i in body:
            delta = i.address-start
            if site-10 <= delta <= max(sites)+5 or any(x-12 <= delta <= x for x in sites):
                show(i)
    for addr,expected in ((loc1,exhausted),(loc2,invalid)):
        assert resolved[addr]==0x43a956 and read(addr,24)==expected
        print('location',hex(addr),expected.hex(),struct.unpack('<QQII',expected))
    rec = records[va]
    size = bounds[va]-va
    assert rec['end']==bounds[va] and size==554 and rec['dependency']=='rust-alloc'
    off = rec['source_offset']
    raw = bodies[off:off+size]
    assert sha256(raw).hexdigest()==rec['source_body_sha256']
    target = read(va,size)
    assert sha256(target).hexdigest()==rec['target_body_sha256']
    print('compiler',off,rec['symbol'],raw.hex())
    code = decode(va)
    for i in code:
        show(i)
    rels = rec['relocations']
    assert [(r['offset'],r['kind']) for r in rels]==[(527,2),(533,9),(542,2),(548,9)]
    targets = [loc1,0x64df830,loc2,0x64df830]
    rip = [i for i in code if 'rip' in i.op_str]
    assert [i.address+i.size+i.disp for i in rip]==targets
    assert [i.address-va+i.disp_offset for i in rip]==[r['offset'] for r in rels]
    linked = link(raw,va,rels,targets)
    assert linked==target and raw!=target and standalone!=target
    for index in range(4):
        wrong = targets.copy()
        wrong[index] += 8
        assert link(raw,va,rels,wrong)!=target
    assert link(raw,va,rels,[loc2,targets[1],loc1,targets[3]])!=target
    bad = bytearray(raw)
    bad[0x1d6] ^= 1
    assert link(bad,va,rels,targets)!=target
    print('PASS',hex(va),'raw differences',sum(x!=y for x,y in zip(raw,target)),
          'linked',size,sha256(linked).hexdigest(),'six controls rejected')
