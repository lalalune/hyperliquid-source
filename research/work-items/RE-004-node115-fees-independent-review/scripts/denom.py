"""Review: own derivation of the functions that belong to fees. Uses only graph.pkl (own decode) for the derivation;
the registry is read afterwards for the comparison."""
import pickle,bisect,re,collections,json,sys
from elfown import *
E=Elf(); F,G=pickle.load(open('work/r/graph.pkl','rb')); ST=[f[0] for f in F]; END={f[0]:f[1] for f in F}
def fn(a):
    i=bisect.bisect_right(ST,a)-1
    return ST[i] if i>=0 and a<F[i][1] else None
refs=collections.defaultdict(set); callers=collections.defaultdict(set); callees=collections.defaultdict(set)
for k,L in G.items():
    s=ST[k]
    for a,op,t in L:
        if op=='call' or op[0]=='j':
            if t in END: callers[t].add(s); callees[s].add(t)
        else:
            refs[t].add(s)
            if op in('Rcall','Rjmp','Rmov'):
                p=E.ptr(t)
                if p and p[0]=='addr' and p[1] in END: callers[p[1]].add(s); callees[s].add(p[1])
            if t in END: callers[t].add(s); callees[s].add(t)
# address-taken slots in data (vtables): slot -> function
slots=collections.defaultdict(list)
for a,(t,i,ad) in E.rela.items():
    if t==8 and ad in END and E.where(a)=='.data.rel.ro': slots[ad].append(a)
relro=sorted(a for a in refs if E.where(a)=='.data.rel.ro')
def slot_users(a):
    "functions that load the closest referenced object start at or before this slot (within 0x100)"
    i=bisect.bisect_right(relro,a)-1
    return refs[relro[i]] if i>=0 and a-relro[i]<=0x100 else set()
rod=E.sec['.rodata']; RB=E.d[rod['off']:rod['off']+rod['size']]
def strs(pat): return [rod['addr']+m.start() for m in re.finditer(pat,RB)]
back=collections.defaultdict(list)
for a,(t,i,ad) in E.rela.items():
    if t==8: back[ad].append(a)
FILES=[b'l1/src/fees/compute.rs',b'l1/src/fees/fees.rs',b'l1/src/raw_vlm.rs',b'l1/src/scaled_vlm.rs']
S={}; ev=collections.defaultdict(list); locs=[]
for f in FILES:
    for a in strs(re.escape(f)):
        for b in back[a]:
            ln=E.ptr(b+8)[1]; l,c=struct.unpack('<II',E.rd(b+16,8))
            if ln!=len(f): continue
            us=refs.get(b,set())|refs.get(b+8,set()); locs.append((hex(b),f.decode(),l,c,sorted(map(hex,us))))
            for u in us: ev[u].append(f'loc {f.decode()}:{l}:{c}')
print('LOCATIONS'); [print(' ',*x) for x in locs]
TY=[b'FeeTracker',b'FeeSchedule',b'FeeRateMap',b'FeeRates',b'VipFees',b'MakerFractionTier',b'StakeDiscountTier',b'FeeTrial',b'RawVlm',b'ScaledVlm',b'UserFees',b'ReferrerState',b'Referrer',b'FeeTiers',b'MmTier',b'VipTier',b'BuilderFee',b'DailyVlm',b'UserVlm',b'FeeState',b'Vlm']
print('TYPE NAMES')
for t in TY:
    for a in strs(rb'(struct |enum |tuple struct |variant |)'+t+rb'[A-Za-z]*'):
        pass
def lit_users(pat,tag):
    for m in re.finditer(pat,RB):
        a=rod['addr']+m.start(); us=set(refs.get(a,()))
        for b in back.get(a,()):
            us|=refs.get(b,set())
            i=bisect.bisect_right(relro,b)-1
        if us:
            print(' ',hex(a),RB[m.start():m.start()+48],len(us),[hex(u) for u in sorted(us)][:12])
            for u in us: ev[u].append(tag+' '+RB[m.start():m.end()].decode('latin1'))
lit_users(rb'(struct|enum|tuple struct) (Fee|Vip|Maker|Stake|Referr|RawVlm|ScaledVlm|MmTier|Vlm|UserFee|Daily|Trial|Builder)[A-Za-z]*','type')
json.dump({hex(k):v for k,v in ev.items()},open('work/r/ev.json','w'),indent=1)
pickle.dump((dict(callers),dict(callees),{k:v for k,v in slots.items()},dict(refs)),open('work/r/rel.pkl','wb'))
W=json.load(open('work/r/W.json')); 
sys.path.insert(0,'tools'); from byte_progress import load_registry; from pathlib import Path
R=load_registry(Path('.'))['windows']; own=collections.defaultdict(list)
for w in R:
    if w.get('target')=='node115': own[w['start']].append((w['component'],w.get('dependency'),w['end'],w['id']))
json.dump({k:v for k,v in own.items()},open('work/r/own.json','w'))
print('SEEDS')
for u,v in sorted(ev.items()): print(' ',hex(u),END[u]-u,own.get(u),v)
