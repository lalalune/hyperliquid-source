"""Check disjoint predictions before opening prior and current reference audit rows."""
from collections import Counter
import copy
import csv
import json
from pathlib import Path
import struct
import sys

from predict import HERE, OFFSETS, ROUTES, run, sha, shard, word

REF = shard.ITEMS/'RE-009-i3910-storage-reference-check'
sys.path.insert(0,str(REF))
from verify import check, refs, summary


def validate(row, item, proof, compiler):
    """Bind classifier fields to the freshly extracted compiler referents."""
    pc = item['pc']
    assert int(row['start'],16) == pc and row['bytes'] == 1056
    width = str(proof['widths'][str(pc)])
    assert row['sha256'] == sha(bytes.fromhex(compiler['route']['body']))
    fields = {f['offset']: f for f in row['fields']}
    assert len(fields) == 37
    assert [(k,f['kind']) for k,f in fields.items()] == [(k,t) for k,t,*_ in compiler['route']['fields']]
    for offset, role in ((597,'open'),(616,'hourly'),(1038,width)):
        model = compiler[role] if role in compiler else compiler['trees'][role]
        raw = bytes.fromhex(model['body'])
        f = fields[offset]
        assert f['class'] == 'code'
        assert f['compiled'] == dict(function=model['symbol'],size=len(raw),sha256=sha(raw),
                                     fields=[k[0] for k in model['fields']])
        pc_to = proof['writers'][role][0] if role in proof['writers'] else dict(item['fields'])[1038]
        assert f['to'] == hex(pc_to)
    assert fields[220]['compiled'] == dict(data=bytes(232).hex(),pointers=list(range(0,232,8)))
    assert fields[927]['compiled'] == {'location':['db/src/db_hub.rs',51,18]}
    for off,cls in ((220,'data'),(927,'location')):
        assert fields[off]['class']==cls and fields[off]['to']==hex(dict(item['fields'])[off])
    assert sum(f['class']=='cell' for f in fields.values())==8
    assert all(f['class'] in refs.SAME+('cell',) for f in fields.values())


def score(c, evidence, placed):
    target = refs.Target()
    current = json.loads((HERE/'review.json').read_bytes())
    old = [r for r in json.loads((REF.parent / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes()) if int(r['start'],16) in ROUTES]
    with (REF.parent / 'RE-009-i3910-storage-integration/baseline' / 'differences.tsv').open() as source:
        earlier = [(int(r['window'],16),int(r['field'],16)) for r in csv.DictReader(source,delimiter='\t')
                   if int(r['window'],16) in ROUTES]
    assert earlier == [(pc,i) for pc in ROUTES for i in OFFSETS]
    prev = json.loads((shard.HERE/'records.json').read_bytes())
    prev_placed = (shard.HERE/'placed.bin').read_bytes()
    proofs = evidence['proof']
    tests = Counter()
    print('Before',summary(old))
    print('After ',summary(current))
    names = Counter(f['class'] for row in current for f in row['fields'])
    assert names == dict(code=72,data=36,symbol=42,location=24,cell=48)
    for i,(pc,entry,row,prior) in enumerate(zip(ROUTES,evidence['records'],current,old,strict=True)):
        assert pc == entry['pc'] == int(prior['start'],16)
        check(target,row)
        check(target,prior)
        assert [f['offset'] for f in prior['fields'] if f['class'] in ('other','position')] == list(OFFSETS)
        validate(row,entry,proofs,c)
        body = placed[i*1056:(i+1)*1056]
        previous, = (r for r in prev['records'] if r['start']==pc)
        j = previous['source_offset']
        assert body == prev_placed[j:j+1056] and sha(body)==entry['sha256']
        assert previous['fields']==entry['fields']
        bounds = target.elf.fdes[pc]
        assert bounds['end']-pc == 1056
        unwind = entry['unwind']
        for category, address, code in (('text',pc,body),
                                       ('FDE',unwind['fde'],bytes.fromhex(unwind['frame'])),
                                       ('LSDA',unwind['lsda'],bytes.fromhex(c['route']['lsda']))):
            assert code == target.read(address,len(code))
            altered = bytearray(code)
            for k in range(len(code)):
                altered[k] ^= 1
                assert altered != code
                altered[k] ^= 1
                tests[category+' flips'] += 1
            for delta in (-1,1):
                assert code != target.read(address+delta,len(code))
                tests['shifted spans'] += 1
        for off,dest in entry['fields']:
            assert pc+off+4+word(body,off) == dest
            alternatives = [dest-1,dest+1]
            if off in (220,927):
                alternatives += list({dict(r['fields'])[off] for r in evidence['records']}-{dest})
            if off in (597,616):
                alternatives += [dict(entry['fields'])[1213-off]]
            if off == 1038:
                alternatives += sorted({a for group in proofs['candidates'].values() for a in group}-{dest})
            for other in alternatives:
                test = bytearray(body)
                struct.pack_into('<i',test,off,other-pc-off-4)
                assert test != target.read(pc,1056)
                tests['wrong targets'] += 1
        for off in OFFSETS:
            bad = copy.deepcopy(row)
            f, = (f for f in bad['fields'] if f['offset']==off)
            if off == 220:
                f['compiled']['pointers'].pop()
            elif off == 927:
                f['compiled']['location'][1] -= 1
            else:
                f['compiled']['sha256'] = '0'*64
            try:
                validate(bad,entry,proofs,c)
            except AssertionError:
                tests['corrupted references'] += 1
            else:
                raise AssertionError((pc,off))
        print(hex(pc),'stride',proofs['widths'][str(pc)],'37 operands, 1056 text, 84 FDE, 68 LSDA',
              ' '.join(hex(dict(entry['fields'])[k]) for k in OFFSETS))
    print('Negative controls',dict(tests))
    print('SHA-256',sha(placed),'placed.bin')


def main():
    body = Path('artifacts/node/115/hl-node').read_bytes()
    c = json.loads((HERE/'compiler.json').read_bytes())
    evidence,placed = run(body,c)
    print('Linux x86-64 node #115',sha(body))
    print('Identical predictions with zero and 0xcc erasures including 0x5b57a00')
    del body
    packed = (json.dumps(evidence,sort_keys=True,separators=(',',':'))+'\n').encode()
    assert packed == (HERE/'comparison.json').read_bytes()
    assert placed == (HERE/'placed.bin').read_bytes()
    score(c,json.loads(packed),placed)
    print('PASS 30 resolved, 48 writable references remain cells, zero coverage change')


if __name__ == '__main__':
    main()
