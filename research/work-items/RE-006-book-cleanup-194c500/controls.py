"""Verify the increment over the prior registered bodies and reject wrong cleanup edges."""
import json
import struct
from replay import links, HERE, PARENT, relative

old = json.loads((PARENT/'comparison.json').read_text())
new = json.loads((HERE/'comparison.json').read_text())
image = links.BASE.WITNESS.Image()
print(new['target']['sha256'])
assert links.digest(image.data)==new['target']['sha256']==old['target']['sha256']
frozen = json.loads((HERE/'previous.json').read_text())['windows']
a = (PARENT/'placed.bin').read_bytes()
b = (HERE/'placed.bin').read_bytes()
assert len(a)==len(b)==45498
rows = new['records']
for j,(w,l,r) in enumerate(zip(frozen,old['records'],rows,strict=True)):
    start,end = r['start'],r['end']
    assert (start,end) in image.extents and (start,end)==(w['start'],w['end'])
    assert w['id']==l['id']==r['id']
    assert l['source_body_sha256']==w['source']['body_sha256']
    added = [x for x in r['placed'] if x['rule'].startswith('cleanup-')]
    assert [x for x in r['placed'] if x not in added]==l['placed']
    sites = {x['offset'] for x in added}
    assert len(sites)==len(added)==11
    assert [x for x in l['relocations'] if x['offset'] not in sites]==r['relocations']
    assert {0x1b68,0x1c3b,0x1c6a} <= {x['offset'] for x in r['relocations']}
    i = r['source_offset']
    body = b[i:i+end-start]
    base = a[i:i+end-start]
    target = image.body(start,end)
    assert links.digest(body)==r['source_body_sha256'] and links.digest(base)==l['source_body_sha256']
    assert links.compare(body,target,r['relocations'])['relocation_qualified']
    restored = bytearray(body)
    for x in added:
        off = x['offset']
        restored[off:off+4] = bytes(4)
        assert relative(image,start+off)==x['destination']
        wrong = rows[j^1 if x['rule']!='cleanup-0x4ee' else (j+2)%6]
        other, = [p['destination'] for p in wrong['placed'] if p['offset']==off]
        bad = bytearray(body)
        struct.pack_into('<i',bad,off,other-start-off-4)
        assert not links.compare(bad,target,r['relocations'])['relocation_qualified']
    assert restored==base
    for short in (body[:-1],body+b'\0'):
        try:
            links.compare(short,target,r['relocations'])
        except ValueError as exc:
            assert 'extent' in str(exc)
        else:
            raise AssertionError('accepted a changed extent')
    print(hex(start),hex(end),l['raw_equal_bytes'][1],r['raw_equal_bytes'][1],len(r['relocations']))
print('rejected 66 alternate cleanup destinations and 12 boundary changes')
