"""Resolve the remaining ThinLTO pattern fields from peers and Location runs."""
import json
from contextlib import redirect_stdout
from io import StringIO
from itertools import permutations
from pathlib import Path
from runpy import run_path

root = Path(__file__).resolve().parent.parent
prior = root/'backtrace-symbol'
with redirect_stdout(StringIO()) as log:
    e = run_path(str(prior/'compare.py'))
require, digest, compare, ctx, sections, rel, body, delta, node, old = (
    e[k] for k in 'require digest compare ctx sections rel body delta node old'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 #115',digest(node),'symbols',digest(log.getvalue().encode()))
pc,helper = 0x5cac060,0x5c81370
for k in (429,474):
    e['e']['edge'](0x5c806c0,k,pc)
t = body(pc)
require(len(t)==2132 and len(sections[2641].data())==2128)
print('NEGATIVE plain',len(sections[2641].data()),'target',len(t))


def read(packet,index,report,blob):
    d = root.parent/('RE-002-node115-'+packet)
    r = json.loads((d/report).read_bytes())['records'][index]
    require((r['start'],r['end'],r['target_body_sha256'])==(pc,pc+len(t),digest(t)))
    raw = (d/blob).read_bytes()[r['source_offset']:][:len(t)]
    require(digest(raw)==r['source_body_sha256'])
    print(packet,index,digest(raw),sum(x==y for x,y in zip(t,raw)),raw.hex())
    return r,raw


wave,raw = read('thinlto-wave2-census',738,'census.json','bodies.bin')
ext,partial = read('thinlto-external-slots-link',710,'linked-comparison.json','linked-code.bin')
require(sections[2641].name.endswith(wave['symbol']) and ext['unlinked_sha256']==digest(raw))
print('SOURCE',wave['cgu'],wave['symbol'])
compare(body(helper),sections[491].data(),range(241))
print('SIMD',hex(helper),sections[491].name,body(helper).hex())
for slot,a in [(0x64dfcb8,0x167ff90),(0x64df670,0x16806c0),(0x64df620,0x1680cbf)]:
    require(ctx['writers'][slot]==a)
    print('RELATIVE',hex(slot),hex(a))
require(ctx['slots']['bcmp']==[0x64df9f8])
external = [0x64dfcb8,0x64df9f8,0x64df9f8,0x64df670]+[0x64df620]*6
pred = bytearray(raw)
fields = wave['relocations']
require([r for r in fields if r['kind']!=9]==ext['relocations'])
require([r['offset'] for r in fields if r['kind']==9]==ext['placed'])
for r in fields:
    k = r['offset']
    require((r['width'],r['addend'],raw[k:k+4])==(4,-4,bytes(4)))
    if r['kind']==9:
        a = external.pop(0)
        pred[k:k+4] = delta(a-pc-k-4)
        print('EXTERNAL',k,hex(a))
require(not external)
compare(partial,pred,ext['placed'])


def cluster(ids):
    starts = set.intersection(*[{a-24*k for a in old['matches'](i)}
                                for k,i in enumerate(ids)])
    start, = starts
    print('UNIQUE RUN',ids,hex(start))
    return {i:start+24*k for k,i in enumerate(ids)}


loc = cluster([2802,2805,2807,2809,2811]) | cluster([3906,3912])
for r in ext['relocations']:
    k = r['offset']
    if r['kind']==4:
        require(raw[k-1]==0xe8)
        pred[k:k+4] = delta(helper-pc-k-4)
        print('CALL',k,hex(helper))
    else:
        require(r['kind']==2)
sites = [r['offset'] for r in fields if r['kind']==2]
require(len(sites)==7 and raw[sites[0]-3:sites[0]]==bytes.fromhex('4c8d05'))
require(all(raw[k-3:k]==bytes.fromhex('488d15') for k in sites[1:]))
refs = [ctx['section'](r) for r in rel[2641].iter_relocations() if r['r_info_type']==2]
require(refs[0]==3906 and sorted(refs[1:])==[2807,2807,2809,2809,2811,2811])
# Cold blocks changed order. Compare every assignment of the same multiset.
def candidate(order):
    image = pred.copy()
    for k,i in zip(sites,[3906,*order],strict=True):
        image[k:k+4] = delta(loc[i]-pc-k-4)
    return image


orders = sorted(set(permutations(refs[1:])))
hits = [seq for seq in orders if candidate(seq)==t]
order, = hits
require(len(orders)==90 and order!=tuple(refs[1:]))
print('PLAIN',refs,'ORDERS',len(orders),'MATCHES',hits)
placed = candidate(order)
for k,i in zip(sites,[3906,*order],strict=True):
    print('LOCATION',k,i,hex(loc[i]))
compare(t,placed,range(len(t)))
print('TARGET',hex(pc),hex(pc+len(t)),digest(t),t.hex())
print('PASS 23 fields, 2132 bytes, 89 rejected permutations and per-byte controls')
