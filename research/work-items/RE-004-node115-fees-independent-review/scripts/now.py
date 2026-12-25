"State of the fees functions on current main: list differences, functions without an owner, unwind rows, checklist."
import sys,json,collections
sys.path.insert(0,'work/r')
from info import *
R=json.load(open('work/r/ident.json')); A={int(r['start'],16):r for r in R}
inv={int(l.split('\t')[0],16) for l in open('research/work-items/RE-004-node115-fees-function-inventory/inventory.tsv').read().splitlines()[1:]}
print('registered',len(A),sum(r['size'] for r in R),'verdicts',collections.Counter(r['verdict'] for r in R),'raw bytes',sum(r['size'] for r in R if r['raw_equal']))
print('fields',sum(r['fields'] for r in R),'masked',sum(r['masked'] for r in R),'differ',sum(r['diff_bytes'] for r in R),'not a field',sum(len(r['not_a_field']) for r in R),'bad',[r['start'] for r in R if r['bad']])
print('raw with filled operand',sum(1 for r in R if r['raw_equal'] and (r['unmasked_genuine'] or r['fields'])),'without',[(r['start'],r['size']) for r in R if r['raw_equal'] and not (r['unmasked_genuine'] or r['fields'])])
print('registered, not in inventory',[(hex(a),A[a]['size'],A[a]['packet']) for a in sorted(set(A)-inv)]); print('inventory, not registered as fees',[hex(a) for a in sorted(inv-set(A)) if a in END],len(inv))
have=set()
for p in ('RE-002-node115-unwind-comparison','RE-004-node115-fees-unwind'):
    for l in open(f'research/work-items/{p}/results.tsv'):
        f=l.split('\t')
        try: have.add(int(f[0],16))
        except ValueError: pass
m=[a for a in sorted(A) if a not in have]; print('no row in the two component unwind tables',len(m),sum(A[a]['size'] for a in m),[hex(a) for a in m])
fees={a for a,v in own.items() if any(c=='fees' for c,d,e,i in v)}
print('no owner, only fees callers',[(hex(a),END[a]-a) for a in sorted(END) if a not in own and callers.get(a) and all(c in fees for c in callers[a])])
print('no owner inside 0x3c154d0..0x3c1fd80',[hex(a) for a in END if 0x3c154d0<=a<0x3c1fd80 and a not in own])
for a in (0x3c1ba40,0x3876290,0x44896f0,0x3c10000,0x44859a0,0x3c0e500,0x54c6f10,0x54c7b10,0x297b000,0x2c59480,0x54c6a10,0x54c6c90,0x58dd1e0,0x58ddbc0):
    print(hex(a),END[a]-a,o(a),own.get(a,[['']*4])[0][3])
