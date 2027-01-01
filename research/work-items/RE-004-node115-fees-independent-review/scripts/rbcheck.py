"""For the sampled and core windows: find the compiled body in fresh build output, compare it with #115 outside the
recorded fields, then compare what every field reaches (import names, constant bytes, Locations, callee bodies) and the unwind record."""
import json,re,os,sys,glob,struct,collections,subprocess
from elfown import *
import elfown


def _raise_walk_error(error):
    raise error
N=Elf(); NF={f[0]:f for f in N.fdes()}
R={r['id']:r for r in json.load(open('work/r/ident.json'))}
S=set(json.load(open('work/r/sample.json')))
CORE=[0x3876290,0x3c1ae50,0x3c15ba0,0x3c16680,0x3c193d0,0x2beafb0,0x54c2af0,0x54c4510]
BUILD={'RE-004-node115-fees-perp-quote-exact':['perp'],'RE-004-node115-fees-spot-quote-exact':['spot'],'RE-004-node115-fees-register-referrer-exact':['referrer'],'RE-004-node115-fees-distribution-exact':['distribution'],'RE-004-fees-update-triplets':['triplets'],
'RE-001-node115-first-party-ws-thinlto-wave1-census':['wsthin'],'RE-004-node115-fee-state-visitors':['statevis'],'RE-002-node115-elf-json-struct-readers':['json1','json2'],'RE-001-node115-first-party-serde-wave3-census':['serde3m','serde3a'],'RE-001-node115-first-party-serde-wave2-census':['serde2'],
'RE-004-node115-fee-referrer-state':['refstate_a','refstate_b','refstate_c'],'RE-001-node115-first-party-serialize-wave4-census':['ser4'],'RE-001-node115-first-party-serialize-wave2-census':['ser2'],'RE-010-node115-exchange-state-serializers':['exstate'],'RE-008-alt-exchange-book-records':['exbook'],
'RE-004-node115-daily-fee-sweep-twins':['sweep'],'RE-004-i3913-fees-rmp-serializers-wave1':['rmp1'],'RE-004-i3913-fees-rmp-serializers-wave2':['rmp2'],'RE-004-node115-defaults-and-chain-next':['defaults'],'RE-004-node115-open-order-cap':['ordercap']}
BYSTART={0x3876290:['solvleaf'],0x3c1ae50:['distmain'],0x1805200:['evm'],0x22f06c0:['twins'],0x27584e0:['uservol'],0x2766e30:['refrow'],0x47e5be0:['serdeb'],0x5497eb0:['dayrates'],**{a:['expecting'] for a in (0x2773550,0x292cd70,0x36ccf70,0x3c4d370,0x5616630,0x5616810)}}
BUILD['RE-002-node115-elf-json-struct-readers']=['json1']; BUILD['RE-001-node115-first-party-serde-wave3-census']=['serde3main','serde3aliases']
def files(d):
    out=[]
    for r,ds,fs in os.walk('work/rb/'+d, onerror=_raise_walk_error):
        if '/build/' in r or 'incremental' in r: continue
        for f in fs:
            p=os.path.join(r,f)
            if os.path.islink(p) or f.endswith(('.d','.rmeta','.rlib','.json','.log','.bc','.a')): continue
            with open(p,'rb') as h:
                if h.read(4)==b'\x7fELF': out.append(p)
    return sorted(out,key=lambda p:(not is_exe(p),p))
def is_exe(p):
    with open(p,'rb') as h: return struct.unpack('<H',h.read(18)[16:18])[0]!=1
def pat(t,offs,starts):
    b=bytearray(); last=0
    for o in sorted(offs):
        b+=re.escape(t[last:o])+b'.{4}'; last=o+4
    return re.compile(bytes(b+re.escape(t[last:])),re.S)
syms={}
def symtab(p):
    if p not in syms:
        m={}
        for l in subprocess.run(['llvm-nm','-C','--defined-only',p],capture_output=True,text=True).stdout.splitlines():
            q=l.split(' ',2)
            if len(q)==3: m[int(q[0],16)]=q[2]
        syms[p]=m
    return syms[p]
def cfa(E,f):
    "CFA instructions plus LSDA call sites relative to the function, action table presence"
    a=f[2]; L,=struct.unpack('<I',E.rd(a,4)); raw=E.rd(a,4+L)
    cie=f[3]; CL,=struct.unpack('<I',E.rd(cie,4)); craw=E.rd(cie,4+CL)
    aug=craw[9:craw.index(b'\0',9)].decode()
    p=16; al=raw[p]; ins=raw[p+1+al:].rstrip(b'\0')
    ls=None
    if f[4]:
        d=E.rd(f[4],4); q=f[4]; b=E.rd(q,3000) or E.rd(q,400) or E.rd(q,60); i=0
        def u():
            nonlocal i
            r=s=0
            while 1:
                c=b[i]; i+=1; r|=(c&127)<<s; s+=7
                if not c&128: return r
        lp=b[i]; i+=1
        if lp!=0xff: u()
        tt=b[i]; i+=1
        if tt!=0xff: u()
        ce=b[i]; i+=1; n=u(); e=i+n; ls=[]
        while i<e:
            if ce==1: ls.append((u(),u(),u(),u()))
            elif ce==3: x=struct.unpack_from('<III',b,i); i+=12; ls.append((*x,u()))
            else: raise ValueError(ce)
    return aug,ins,ls
def ref(E,a,p=None):
    "describe what an operand reaches"
    k=E.where(a)
    if k in('.got','.got.plt'):
        v=E.ptr(a)
        if v and v[0]=='sym': return ('import',v[1].split('@')[0])
        if v and v[0] in('addr','raw') and v[1]: return ref(E,v[1],p)
        return ('null',)
    if k=='.plt':
        b=E.rd(a,6)
        if b[:2]==b'\xff\x25': return ref(E,a+6+struct.unpack_from('<i',b,2)[0],p)
    if k in('.text','.init'): return ('code',a)
    if k=='.data.rel.ro':
        q=E.ptr(a); l=E.ptr(a+8)
        if q and q[0]=='addr' and E.where(q[1])=='.rodata' and l and l[0]=='raw' and l[1]<300:
            s=E.rd(q[1],l[1])
            if s.endswith(b'.rs'): return ('location',s.decode(),struct.unpack('<II',E.rd(a+16,8)))
        return ('relro',)
    if k in('.rodata',): return ('rodata',E.rd(a,8))
    return (k,)
def jump(va,st,y,a,E,size):
    'both sides are tables of 32-bit offsets that reach the same places of the function (at least two entries)'
    n=0
    for i in range(400):
        p=va+struct.unpack('<i',N.rd(va+4*i,4))[0]-st; q=y+struct.unpack('<i',E.rd(y+4*i,4))[0]-a
        if not 0<=p<size: break
        if p!=q: return False
        n+=1
    return n>1
out=[]; tot=collections.Counter()
for i,r in sorted(R.items(),key=lambda z:int(z[1]['start'],16)):
    st=int(r['start'],16)
    if i not in S and st not in CORE: continue
    dirs=BYSTART.get(st) or BUILD.get(r['packet'])
    if not dirs: out.append((r['start'],r['size'],r['packet'],'copy/placed: no build of its own')); print(*out[-1]); tot['no own build']+=1; continue
    t=N.rd(st,r['size']); fld=r['targets']+r['unmasked']; offs=[x[0] for x in fld]
    P=pat(t,offs,st); hits=[]
    for d in dirs:
        for f in files(d):
            b=open(f,'rb').read()
            for m in P.finditer(b): hits.append((f,m.start()))
    if not hits: out.append((r['start'],r['size'],r['packet'],'NOT FOUND in rebuild')); print(*out[-1]); tot['not found']+=1; continue
    tot['found']+=1; tot['bytes found']+=r['size']; exe=[h for h in hits if is_exe(h[0])]
    line=[r['start'],r['size'],r['packet'],f'found {len(hits)} time(s)']
    if exe:
        f,o=exe[0]; E=Elf(f); a=next(lo+o-off for lo,hi,off,k in E.alloc if off<=o<off+hi-lo); EF={x[0]:x for x in E.fdes()}
        c1=cfa(N,NF[st]); c2=cfa(E,EF[a]) if a in EF and EF[a][1]-a==r['size'] else None
        line.append('unwind '+('equal' if c1==c2 else 'ABSENT' if c2 is None else 'DIFFERENT '+str([x==y for x,y in zip(c1,c2)])))
        cnt=collections.Counter(); bad=[]
        for off,kind,va in fld:
            if kind=='tls': cnt['tls']+=1; continue
            x=ref(N,va); y=ref(E,a+off+4+struct.unpack('<i',E.rd(a+off,4))[0] + (va-(st+off+4+struct.unpack_from('<i',t,off)[0])))
            if x[0]!=y[0]: cnt['kind differs']+=1; bad.append((hex(off),x[:3],y[:3])); continue
            if x[0]=='code':
                n=NF.get(x[1]); m=EF.get(y[1]); same=n and m and n[1]-n[0]==m[1]-m[0]
                cnt['callee same size' if same else 'callee other size']+=1
                if not same: bad.append((hex(off),hex(x[1]),n and n[1]-n[0],symtab(f).get(y[1],'?')[:70],m and m[1]-m[0]))
            elif x[0]=='rodata' and x!=y and jump(va,st,y0:=a+off+4+struct.unpack('<i',E.rd(a+off,4))[0],a,E,r['size']): cnt['jump table equal']+=1
            elif x==y: cnt[x[0]+' equal']+=1
            else: cnt[x[0]+' differs']+=1; bad.append((hex(off),x,y))
        line+= [dict(cnt)]
        for k,v in cnt.items(): tot['field '+k]+=v
        out.append(tuple(line)); print(*line)
        for b in bad[:12]: print('      ',*b)
    else: line.append('object only'); out.append(tuple(line)); print(*line)
print(tot)
json.dump(out,open('work/r/rbcheck.json','w'),indent=1,default=str)
