"""Target side of every recorded field: what the node reaches, and what the record says about it."""
import json,collections,re
from info import *
W={w['id']:w for w in json.load(open('work/r/W.json'))}
R=json.load(open('work/r/ident.json'))
def name(a):
    k=E.where(a)
    if k in('.got','.got.plt','.data.rel.ro'):
        p=E.ptr(a)
        if p: return (k,p)
    if k=='.plt':
        b=E.rd(a,16)
        if b[:2]==b'\xff\x25': return (k,E.ptr(a+6+struct.unpack_from('<i',b,2)[0]))
    return (k,None)
def norm(s):
    s=re.sub(r'^\.data\.rel\.ro\.|^\.rodata\.','',s)
    return s
KEYS=('symbol','symbol_va','destination','target_va','target','got_target','destination_va','relative_target','data_hex','words','location','bytes','literal','constant','operand_va','slot','role','label')
stat=collections.Counter(); bysym=collections.defaultdict(collections.Counter); contr=[]; libc=collections.Counter(); nobind=collections.defaultdict(lambda:[0,0])
for r in R:
    start=int(r['start'],16); tg={x[0]:x for x in r['targets']}
    for x in r['recs']:
        off=x.get('offset'); off=off if off<start else off-start
        t=tg.get(off)
        if not t: stat['no operand']+=1; continue
        va=t[2]; kw,p=name(va) if t[1]!='tls' else ('tls',None)
        has=[k for k in KEYS if x.get(k) not in(None,'')]
        stat['bound' if any(k in has for k in KEYS[:16]) else 'role/label only' if has else 'offset only']+=1
        if not any(k in has for k in KEYS[:16]): nobind[r['packet']][0]+=1; nobind[r['packet']][1]|=0
        sym=x.get('symbol')
        final=p[1] if p and p[0]=='addr' and t[1]=='rip' and kw=='.got' else va
        dyn=p[1] if p and p[0]=='sym' else None
        if sym and not re.search(r'anon|\.L|^\.',sym):
            s=re.sub(r'17h[0-9a-f]{16}E$','E',sym); s=re.sub(r'Cs[0-9A-Za-z]{6,}_','Cs_',s)
            bysym[s][dyn or hex(final)]+=1
        for k in('symbol_va','target_va','destination_va','got_target','relative_target','destination','target'):
            v=x.get(k)
            if isinstance(v,str):
                try: v=int(v,0)
                except ValueError: continue
            if isinstance(v,int):
                stat['record has '+k]+=1
                if v not in(va,final,p[1] if p else None,va-(x.get('addend',0)+4),final-(x.get('addend',0)+4)): contr.append((r['start'],off,k,hex(v),hex(va),str(p),x.get('addend')))
print(stat); print('contradictions',len(contr)); [print(' ',c) for c in contr[:40]]
multi={s:c for s,c in bysym.items() if len(c)>1}
print('symbols',len(bysym),'with several targets',len(multi))
for s,c in sorted(multi.items(),key=lambda z:-len(z[1]))[:45]: print(' ',s[:150],dict(c.most_common(6)),len(c))
print('no destination record, by packet'); [print(' ',k,v[0]) for k,v in sorted(nobind.items(),key=lambda z:-z[1][0])]
