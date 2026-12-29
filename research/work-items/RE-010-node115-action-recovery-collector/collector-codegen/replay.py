"""Two independent instruction streams and exception tables, common synthetic memory."""
import json
from pathlib import Path
import struct
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import check as c
import probe as p
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__

im = c.model.load_image(expected=c.TARGET)
tables = c.read_tables(im)
cases = c.generate(im, tables)
assert cases == (here.parent/'cases.tsv').read_text(encoding="utf-8")
for i in range(2):
    with tempfile.TemporaryDirectory(dir=c.ROOT/'work') as tmp:
        obj = c.build(Path(tmp), cases)
    data = c.extract(im, tables, obj)
    for file, value in data.items():
        assert value == (here.parent/file).read_text(encoding="utf-8")
    print('build', i, c.sha(obj), '537 Rust checks')
print("target", c.TARGET, "collector.rs",c.sha((here.parent/"collector.rs").read_bytes()))
print('capstone', __version__)
records = json.loads(data['records.json'])['records']
raw = bytes.fromhex(data['rebuilt.hex'])
bodies, unwind, pads = {}, {}, {}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
for row in records:
    start, off, size = row['start'], row['source_offset'], row['source_size']
    body = bytearray(raw[off:off+size])
    assert c.sha(body) == row['source_body_sha256']
    rel = row.get('relocations',row.get('object_relocations'))
    if start == p.BATCH:
        assert rel[0]['section'].startswith('.text._ZN9collector7process')
        assert rel[6]['section']==records[0]['relocations'][0]['section']
        assert rel[8]['symbol']=='_Unwind_Resume'
        assert rel[3]['symbol'].endswith('9panic_fmt')
        assert all(rel[i]['symbol'].endswith('16panic_in_cleanup') for i in [5,9])
        sections = {v['name']:v for v in c.model.sections(obj)}
        assert c.part(obj,sections,rel[1]['section']) == b'too many values pushed to consumer'
        print('panic Location object',c.part(obj,sections,rel[2]['section']).hex())
    for field, dest in zip(rel,row['destinations'],strict=True):
        pos = field['offset']
        assert body[pos:pos+4] == bytes(4)
        struct.pack_into('<i',body,pos,dest+field['addend']-start-pos)
    bodies[start] = bytes(body)
    unwind[start] = p.decode_lsda(bytes.fromhex(row['source_lsda_hex']),0,0)
    print(hex(start),size,c.sha(body),'bound object')
    for left,right in zip(unwind[start]['call_sites'],tables[start]['call_sites'],strict=True):
        assert left['action']==right['action']
        a,b = [int(site['landing_pad'],16) for site in (left,right)]
        assert bool(a)==bool(b)
        if a:
            assert pads.setdefault(start+a,start+b)==start+b
            print('pad',hex(start+a),hex(start+b))

class Object(p.Probe):
    def read_code(self, va, count):
        for start,body in self.code.items():
            if start <= va < start+len(body):
                return bytearray(body[va-start:va-start+count])
        raise AssertionError(hex(va))

    def __init__(self,code=bodies,lsda=unwind):
        super().__init__(im,lsda)
        self.code = code

def compare(left,right,args):
    x = left.case(*args)
    y = right.case(*args)
    assert x == (*y[:3],[pads[a] for a in y[3]],y[4])
    return x

def batch_cases():
    for mode,prefix,cap,tags,faults in p.cases():
        if mode!='cleanup':
            yield prefix,cap,tags,faults
    # Extend to successful writes before failure and nested cleanup failures.
    for n in range(1,9):
        for last in (p.FAIL,p.STOP,p.OK,417):
            for fault in range(n+3):
                yield [0,p.OK],n+2,[i%418 for i in range(n)]+[last,0],[fault]

    for first in range(4):
        for second in range(first+1,5):
            for last in (p.FAIL,p.OK,417):
                yield [0,p.OK,1],6,[2,3,4,last],[first,second]

original = p.expected
def nested(prefix, capacity, tags, faults, cleanup):
    used,calls,reason,drops = original(prefix,capacity,tags,[],cleanup)
    if reason == "ok":
        return used,calls,reason,drops
    # An uncommitted error is outside the slice cleanup guard.
    if drops and drops[0]==len(used) and drops[0] in faults:
        return used,calls,"abort",drops[:1]
    failures = [i for i,index in enumerate(drops) if index in faults]
    if failures:
        reason = "abort"
        if len(failures)>1:
            drops = drops[:failures[1]+1]
    return used,calls,reason,drops

example = ([0,p.OK],3,[0,p.FAIL],[0])
print("original expectation",original(*example,False))
p.expected = nested
target, compiled = p.Probe(im,tables), Object()
print("observed",compare(target,compiled,example))
rows = []
for args in batch_cases():
    rows.append(compare(target,compiled,args))
for args,row in zip(batch_cases(),rows,strict=True):
    if list(args) in [ [[0,p.OK],3,[0,417,0],[3]], [[0,p.OK,1],6,[2,3,4,p.FAIL],[0,2]] ]:
        print('case',args,row)
print('cases',len(rows),c.sha(json.dumps(rows).encode()))
for reason in sorted({x[0] for x in rows}):
    print(reason,sum(x[0]==reason for x in rows))
assert {v for row in rows for v in row[3]} == set(pads.values())
for start,body in bodies.items():
    for label,code,seen in [('rust',body,compiled.seen),('node',bytes.fromhex(next(r['target_hex'] for r in records if r['start']==start)),target.seen)]:
        ins = list(decoder.disasm(code,start))
        assert sum(i.size for i in ins)==len(code)
        missing = [hex(i.address) for i in ins if i.address not in seen]
        print(hex(start),label,len(ins),'unvisited',missing)

for start,pos,byte,args in [
    (p.BATCH,0xb0,0xa3,([],1,[p.STOP],[])),
    (p.BATCH,0x11c,0x83,([],0,[p.OK],[])),
    (p.CLEAN,0x6c,0xa2,([0,p.OK,418,0],4,[p.FAIL],[0])),
]:
    buf = bytearray(bodies[start])
    assert buf[pos]==byte
    buf[pos] ^= 1
    try:
        Object({**bodies,start:bytes(buf)}).case(*args)
    except (ValueError,c.model.Halt) as error:
        print('rejected',hex(start),hex(pos),str(error)[:100])
    else:
        raise AssertionError('mutation missed')
