"""Decode #115 0x5aa86a0 statically: per jump-table arm, the format template or write_str literal and
the (field offset, formatter) argument list. objdump only, no execution. Run from the repository root."""
import re,subprocess,struct
B='artifacts/node/115/hl-node'
d=open(B,'rb').read()
LO,HI=0x5aa86a0,0x5aa9041
txt=subprocess.run(['objdump','-d','--no-show-raw-insn','-M','intel','--start-address=%d'%LO,'--stop-address=%d'%HI,B],capture_output=True,text=True).stdout
ins=[]
for l in txt.splitlines():
    m=re.match(r'\s*([0-9a-f]+):\s+(\S+)\s*(.*)',l)
    if m: ins.append((int(m.group(1),16),m.group(2),re.sub(r'<[^>]*>','',m.group(3)).strip()))
def tmpl(a):
    out=[];i=a
    while True:
        b=d[i];i+=1
        if b==0: break
        if b==0xc0: out.append('{}'); continue
        if b<0x80: out.append(d[i:i+b].decode('latin1'));i+=b;continue
        out.append('<%02x>'%b)
        if len(out)>40: break
    return ''.join(out)
JT=0x939df0
JT_ENTRIES = 46
tg={}
for k in range(JT_ENTRIES):
    t=JT+struct.unpack('<i',d[JT+4*k:JT+4*k+4])[0]
    if not LO<=t<HI: break
    tg.setdefault(t,[]).append(k)
starts = sorted(tg)
rows = []
def val(o,R):
    o=o.strip()
    m=re.match(r'\[(\w+)\+0x([0-9a-f]+)\]$',o)
    if m: return (R.get(m.group(1)),int(m.group(2),16))
    m=re.match(r'\[(\w+)\]$',o)
    if m: return (R.get(m.group(1)),0)
    return None
for s in starts:
    R={'rdi':('fld',0),'rsp':('stk',0)};S={};out=[]
    for a,m,o in [x for x in ins if x[0]>=s]:
        ops=[p.strip() for p in o.split('#')[0].split(',')] if o else []
        c=re.search(r'# ([0-9a-f]+)',o)
        if m=='lea' and c: R[ops[0]]=('fn',int(c.group(1),16))
        elif m=='lea':
            b=val(ops[1].replace('QWORD PTR ',''),R)
            if b and b[0]: R[ops[0]]=(b[0][0],b[0][1]+b[1])
        elif m=='inc' and ops[0] in R: R[ops[0]]=(R[ops[0]][0],R[ops[0]][1]+1)
        elif m=='add' and ops[0]!='rsp' and ops[0] in R and ops[1].startswith('0x'): R[ops[0]]=(R[ops[0]][0],R[ops[0]][1]+int(ops[1],16))
        elif m=='mov' and ops[0].startswith('QWORD PTR [rsp'):
            v=val(ops[0][10:],R); S[v[1]]=R.get(ops[1])
        elif m=='mov' and ops[1] in R and not ops[0].startswith('QWORD'): R[ops[0]]=R[ops[1]]
        elif m=='mov' and ops[0] in ('rdi','rsi','rax'): R[ops[0]]=None
        if m=='ret' or (m=='jmp'): break
    args=[];i=0x10
    while i in S and S[i] and S[i][0]=='stk':
        p=S[S[i][1]] if S[i][1] in S else None
        args.append(('+%#x'%p[1] if p else '?', hex(S[i+8][1]) if S.get(i+8) else '?')); i+=16
    text=None;lit=None
    for a2,m2,o2 in [x for x in ins if x[0]>=s]:
        c=re.search(r'# ([0-9a-f]+)',o2)
        if m2=='lea' and c and o2.startswith('rdx'): text=tmpl(int(c.group(1),16))
        if m2=='lea' and c and o2.startswith('rsi'): lit=int(c.group(1),16)
        if m2=='mov' and o2.startswith('edx,'): text='write_str '+repr(d[lit:lit+int(o2.split(',')[1],16)].decode())
        if m2 in ('ret','jmp'): break
    rows.append((tg[s][0], hex(s), args, text))
for r in sorted(rows): print(*r)
