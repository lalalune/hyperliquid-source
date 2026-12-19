"""Test all newly placed fields against an alternate destination and prior masks."""
import json
import struct
from resolve import HERE, PREV, links, relative

im = links.BASE.WITNESS.Image()
doc = json.loads((HERE/'comparison.json').read_text())
prev = json.loads((PREV/'comparison.json').read_text())
frozen = json.loads((HERE/'previous.json').read_text())['windows']
assert links.digest(im.data)==doc['target']['sha256']==prev['target']['sha256']
print(doc['target']['sha256'])
old = (PREV/'placed.bin').read_bytes()
new = (HERE/'placed.bin').read_bytes()
assert len(old)==len(new)==45498
rows = doc['records']
assert len(rows)==6 and not doc['refuted_predictions']
count = 0
for j,(w,l,r) in enumerate(zip(frozen,prev['records'],rows,strict=True)):
    start,end = r['start'],r['end']
    assert (start,end) in im.extents and (start,end)==(w['start'],w['end'])
    assert w['id']==l['id']==r['id']
    assert l['source_body_sha256']==w['source']['body_sha256']
    added = [x for x in r['placed'] if x['rule'].startswith('visitor-')]
    assert [x for x in r['placed'] if x not in added]==l['placed']
    assert sorted(x['offset'] for x in added)==sorted(x['offset'] for x in l['relocations'])
    assert not r['relocations'] and len(r['placed'])==90
    i = r['source_offset']
    body = new[i:i+end-start]
    base = old[i:i+end-start]
    target = im.body(start,end)
    assert links.digest(body)==r['source_body_sha256'] and links.digest(base)==l['source_body_sha256']
    assert body==target and links.compare(body,target,[])['raw_equal']
    restored = bytearray(body)
    for x in added:
        off = x['offset']
        restored[off:off+4] = bytes(4)
        assert relative(im,start+off)==x['destination']
        for peer in (rows[j^1],rows[(j+2)%6]):
            other, = [p['destination'] for p in peer['placed'] if p['offset']==off]
            if other!=x['destination']:
                break
        assert other!=x['destination']
        bad = bytearray(body)
        struct.pack_into('<i',bad,off,other-start-off-4)
        assert not links.compare(bad,target,[])['relocation_qualified']
        count+=1
    assert restored==base
    for bad in (body[:-1],body+b'\0'):
        try:
            links.compare(bad,target,[])
        except ValueError as exc:
            assert 'extent' in str(exc)
        else:
            raise AssertionError('accepted a changed extent')
    print(hex(start),hex(end),l['raw_equal_bytes'][1],len(body),len(added),links.digest(body))
assert count==104
print('rejected',count,'alternate destinations and 12 boundary changes')
bad_order = json.loads((HERE/'rejected.json').read_text())
assert len(bad_order)==30
for x in bad_order:
    r, = [r for r in rows[2:4] if r['id']==x['id']]
    assert relative(im,r['start']+x['offset']) != x['predicted']
    assert relative(im,sum(t['start'] for t in rows[2:4])-r['start']+x['offset']) == x['predicted']
print('reproduced 30 refutations of ordering by sequence VA')
