import pickle,json,collections,bisect
from elfown import *
E=Elf(); F,G=pickle.load(open('work/r/graph.pkl','rb')); ST=[f[0] for f in F]; END={f[0]:f[1] for f in F}
callers,callees,slots,refs=pickle.load(open('work/r/rel.pkl','rb'))
ev={int(k,16):v for k,v in json.load(open('work/r/ev.json')).items()}
own={int(k):v for k,v in json.load(open('work/r/own.json')).items()}
A={a for a,v in own.items() if any(c=='fees' and d is None for c,d,e,i in v)}
Adep={a for a,v in own.items() if any(c=='fees' and d for c,d,e,i in v)}
def o(a):
    v=own.get(a); return ';'.join(f"{c}{'/'+d if d else ''}" for c,d,e,i in v) if v else 'UNREG'
print('A',len(A),sum(END[a]-a for a in A if a in END),'not FDE start',[hex(a) for a in A if a not in END],'extent differs',[hex(a) for a in A if a in END and own[a][0][2]!=END[a]])
print('== every FDE in 0x3c14000..0x3c20000')
i=bisect.bisect_left(ST,0x3c14000)
while ST[i]<0x3c20000:
    a=ST[i]; cs=callers.get(a,set()); print(hex(a),END[a]-a,o(a),'callers',len(cs),[hex(c)+':'+o(c) for c in sorted(cs)][:4],'slots',len(slots.get(a,[]))); i+=1
# closure
core={a for a in ev}|{a for a in ST if 0x3c154d0<=a<0x3c1b378 and o(a).startswith('fees')}
S=set(core)
while 1:
    add=set()
    for a in {t for s in S for t in callees.get(s,())}-S:
        cs=callers.get(a,set())-{a}
        if cs and cs<=S and not slots.get(a): add.add(a)
    if not add: break
    S|=add
print('own seeds',len(core),'closure',len(S),sum(END[a]-a for a in S))
x=collections.Counter(o(a) for a in S); print(x)
print('== closure members not counted in A')
for a in sorted(S-A): print(hex(a),END[a]-a,o(a),'callers',len(callers.get(a,())),[hex(c)+':'+o(c) for c in sorted(callers.get(a,()))][:3], ev.get(a,'')and 'SEED')
json.dump(sorted(S),open('work/r/closure.json','w'))
print('== A members outside closure')
for a in sorted(A-S): 
    cs=callers.get(a,set()); print(hex(a),END[a]-a if a in END else None,own[a][0][3],'callers',len(cs),collections.Counter(o(c) for c in cs).most_common(4),'slots',len(slots.get(a,[])))
# from the counted set A: only-fees-callers
S=set(A)
while 1:
    add={a for s in S for a in callees.get(s,()) if a not in S and not slots.get(a) and (callers.get(a,set())-{a}) and callers[a]-{a}<=S}
    if not add: break
    S|=add
print('== only called from A closure:',len(S-A),sum(END[a]-a for a in S-A), collections.Counter(o(a) for a in S-A))
for a in sorted(S-A): print(hex(a),END[a]-a,o(a),own.get(a,[['','','','']])[0][3],[hex(c) for c in sorted(callers[a])][:3])
print('== unowned direct callees of A')
U={t for s in A for t in callees.get(s,()) if t not in own}
for a in sorted(U): print(hex(a),END[a]-a,len(callers[a]),[hex(c)+':'+o(c) for c in sorted(callers[a])][:5])
