from target import Indexed, capacity, here, t, b
from collections import Counter
import hashlib

source = Indexed()
inputs, expected, counts = [], [], Counter()
for i in range(1024):
    start = [100, 1, b.INT_MAX, -1][i//64%4]
    fields, out = capacity(source,i,start)
    delta = [1,100,0,-1][i//256]
    inputs.append(' '.join(str(x & b.U64) for x in [delta,*fields])+'\n')
    if out == 'bounds':
        stage = line = out
    else:
        stage = 'negative' if delta<0 else 'reject' if int(out)<delta else 'ok'
        line = out+' '+stage
    expected.append(line)
    if i%64==1 and i<256 or i in (9,17,25,33,41,49,57):
        print(i, start,delta,line, flush=True)
    counts[stage]+=1
print(counts,hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest(), flush=True)
build = t['a']['build']
for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('row.withheld','row.opaque[8]'),('address_hash(self.seeds, k))\n            .map','address_hash([0,0], k))\n            .map'),('row.key == *key {','row.key[..16] == key[..16] {')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
