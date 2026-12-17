"""Static producer xrefs, split and replay over synthetic 80-byte history rings."""
from pathlib import Path
import hashlib, runpy, struct, tempfile
import subprocess as sp

here=Path(__file__).resolve().parent
prior=runpy.run_path(str(here.parent/'pending-upsert/verify.py'))
for a,b in [(0x5afa3b0,0x5afa5cf),(0x5376f80,0x53779bb),
            (0x4de55d0,0x4de5acc),(0x57f2890,0x57f298a)]:
    prior['body'](a,b)
for va,op in {
    0x5afa3d4:'call 0x5373e40',0x5afa3e8:'imul rbx, rcx, 0x68',
    0x5afa415:'mov rax, qword ptr [r14 + 0x10]',0x5afa41e:'add r14, 0x60',
    0x5afa435:'mov rax, qword ptr [r12 - 0x60]',
    0x5afa43a:'movabs rcx, 0x8000000000000001',0x5afa447:'je 0x5afa589',
    0x5afa44d:'mov r13, qword ptr [r12 - 0x68]',0x5afa498:'cmova rax, r13',
    0x5afa4a0:'mov qword ptr [r15 + 0x80], rax',0x5afa4cb:'call 0x4dbe1e0',
    0x5afa4d0:'cmp r13, qword ptr [rsp + 0x10]',0x5afa4d5:'jne 0x5afa4e1',
    0x5afa4d7:'mov word ptr [r15 + 0x90], 1',0x5afa4e1:'sub r13, 0xc350',
    0x5afa4ed:'cmovb r13, rax',0x5afa50f:'call 0x5376f80',
    0x5afa539:'add r12, 0x68',0x5afa541:'jne 0x5afa430',
    0x5376fc0:'call 0x4de55d0',0x5376ff4:'movupd xmmword ptr [rbp + 0x18], xmm0',
    0x4de568a:'call 0x57f2890',0x4de59eb:'mov qword ptr [r14 + 0x18], r13'
}.items():prior['flat']['check'](va,op)

def suffix(rows,cap,head,t):
    # Build physical split slices, select via wrapped first key and
    # lower-bound the chosen segment. Copy the corresponding suffix.
    buf=bytearray(80*cap)
    for i,h in enumerate(rows):
        struct.pack_into('<Q',buf,80*((head+i)%cap),h)
    key=lambda i:struct.unpack_from('<Q',buf,80*i)[0]
    n=min(cap-head,len(rows))
    m=len(rows)-n
    if m and key(0)<t:
        lo,hi,shift=0,m,n
    else:
        lo,hi,shift=head,head+n,-head
    while lo<hi:
        mid=(lo+hi)//2
        if key(mid)<t:lo=mid+1
        else:hi=mid
    i=lo+shift
    return [key(j) for j in range(head+i,head+n)]+[key(j) for j in range(max(i-n,0),m)]

stop=2**63+1
maxkey=2**64-1
batch=[]
expected=[]
for k in [0,1,49999,50000,50001,50002,2**63-1,2**63,2**63+50000,maxkey]:
    t=max(k-50000,0)
    keys=sorted({0,1,max(0,t-1),t,t+1,k,2**63,maxkey})
    for head in range(len(keys)+2):
        for watermark in [0,2**63,maxkey]:
            for state in [k,t,42]:
                for case_index in range(12):
                    cut=case_index%6
                    records=[(t,0),(k,2**63),(k,2),(0,1),(maxkey,0)]
                    if case_index>=6:records[0],records[1]=records[1],records[0]
                    if cut<5:records[cut]=(records[cut][0],stop)
                    batch.append(' '.join(map(str,[watermark,state,len(keys),*keys,*sum(records,())])))
                    live=keys
                    cap=len(keys)+2
                    start=head
                    pending=set()
                    high=watermark
                    word=0x55aa
                    for h,tag in records:
                        if tag==stop:break
                        high=max(high,h)
                        if h==state:word=1
                        pending.add(h)
                        live=suffix(live,cap,start,max(h-50000,0))
                        cap,start=len(live),0
                    out=[str(cut),str(high),str(word)]
                    selected=sorted(pending.intersection(live))
                    for label,values in [('h',live),('p',sorted(pending)),('s',selected),('c',selected)]:
                        out.extend(label+str(h) for h in values)
                    expected.append(' '.join(out))
with tempfile.TemporaryDirectory() as tmp:
    lib,exe=Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
    rust=['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    actual=sp.check_output([exe],input=('\n'.join(batch)+'\n').encode())
    for case,got,want in zip(batch,actual.decode().splitlines(),expected,strict=True):
        assert got==want,(case,got,want)
    print('producer',len(batch),hashlib.sha256(actual).hexdigest())
