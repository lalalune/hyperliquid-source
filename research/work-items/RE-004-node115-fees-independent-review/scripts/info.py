import pickle,json,collections,bisect,sys,re
from elfown import *
E=Elf(); F,G=pickle.load(open('work/r/graph.pkl','rb')); ST=[f[0] for f in F]; IX={a:i for i,a in enumerate(ST)}; END={f[0]:f[1] for f in F}
callers,callees,slots,refs=pickle.load(open('work/r/rel.pkl','rb'))
own={int(k):v for k,v in json.load(open('work/r/own.json')).items()}
def o(a):
    v=own.get(a); return ';'.join(f"{c}{'/'+d if d else ''}" for c,d,e,i in v) if v else 'UNREG'
def locs(s):
    out=[]
    for a,op,t in G.get(IX[s],[]):
        if op=='call' or op[0]=='j': continue
        if E.where(t)=='.data.rel.ro':
            p=E.ptr(t); q=E.ptr(t+8)
            if p and p[0]=='addr' and q and q[0]=='raw' and 0<q[1]<200:
                b=E.rd(p[1],q[1])
                if b and all(32<=c<127 for c in b):
                    l,c=struct.unpack('<II',E.rd(t+16,8)); out.append(b.decode()+(f':{l}:{c}' if b.endswith(b'.rs') else ''))
    return collections.Counter(out)
if __name__=='__main__':
    for x in sys.argv[1:]:
        a=int(x,16); print('##',x,END[a]-a,o(a),own.get(a,[['','','','']])[0][3],'slots',len(slots.get(a,[])))
        print('  callers',[hex(c)+':'+o(c) for c in sorted(callers.get(a,()))][:10],len(callers.get(a,())))
        print('  callees',[hex(c)+':'+o(c) for c in sorted(callees.get(a,()))][:40])
        print('  locs',dict(locs(a)))
