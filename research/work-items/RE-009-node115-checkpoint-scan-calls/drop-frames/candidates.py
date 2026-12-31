"""Export the three delegated cleanup FUNCs for controller review."""
import json
import sys
from pathlib import Path
from check_frames import body, capture, digest, items, objects, resolve
from compare import SHA256

old = items/'RE-009-node115-checkpoint-scan-errors/delegated-cleanup/offline.log'
rows = json.loads(old.read_text().splitlines()[-1])
wanted = {r['source_sha256']:r['start'] for r in rows}
a = objects(sys.argv[1],wanted)
assert a == objects(sys.argv[2],wanted)
node = capture()
out = Path(sys.argv[3])
data = bytearray()
records = []
for row in rows:
    va = row['start']
    name,raw,rels,*_ = a[va]
    actual = body(node,va)
    assert digest(actual) == row['target_sha256'] and len(raw) == len(actual)
    fields = [dict(offset=p,kind=k,addend=add,width=4) for p,k,add in rels]
    assert fields == row['relocations']
    refs = [resolve(actual,va,p) for p,_,_ in rels]
    assert refs == row['refs']
    placed = bytearray(raw)
    for (p,_,add),dest in zip(rels,refs,strict=True):
        assert placed[p:p+4] == bytes(4)
        placed[p:p+4] = (dest+add-va-p).to_bytes(4,"little",signed=True)
    assert placed == actual
    print(hex(va),len(placed),"bytes equal using prior destinations")
    diff = [p for p,x in enumerate(raw) if x != actual[p]]
    assert diff == row['raw_difference_offsets']
    assert set(diff) <= {p+i for p,_,_ in rels for i in range(4)}
    records.append(dict(start=va,end=va+len(raw),symbol=name,source_offset=len(data),
                        source_body_sha256=digest(raw),target_body_sha256=digest(actual),
                        relocations=fields,refs=refs,raw_difference_offsets=diff))
    data.extend(raw)
assert len(data) == 276
(out/'delegated.hex').write_text(data.hex()+'\n')
(out/'candidates.json').write_text(json.dumps(dict(target_sha256=SHA256,records=records),
                                             indent=2, sort_keys=True)+'\n')
