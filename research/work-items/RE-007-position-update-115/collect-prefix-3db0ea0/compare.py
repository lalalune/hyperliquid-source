"""Decode normal collection paths, nesting the existing cursor interpreter."""
import check_cursor as cursor
from check_cursor import ph
from trace import decode
from struct import pack,pack_into,unpack_from
import hashlib,inspect,json,sys,subprocess

code=decode(0x3db0eb0,0x3db10a7)
for site in [0x3ce5ee9,0x3cd2689]:
    assert decode(site,site+5)[site][2]==[0x3db0ea0]
# Add unsigned above, vector moves and the two nested call types.
body=inspect.getsource(cursor.propagate)
body=body.replace('range(1000)','range(50000)').replace('"movups"', '"movups","movaps","movabs"')
body=body.replace('if "nop" in m:', 'if "nop" in m or (m=="xchg" and args[0]==args[1]):')
body=body.replace('"jmp","jne"', '"jmp","ja","jne"').replace('if (m=="jmp"', 'if ((m=="ja" and not c and not z) or m=="jmp"')
body=body[:body.index('        if m=="call":')]+'''
        if m=="call":
            if a==0x390eca0:
                cursor.propagate(events,cursor.code,0x390ecab,0x390ef5d,mem,
                                 rdi=r['rdi'],rsi=r['rsi'],rsp=r['rsp']-256)
                calls[pc]+=1
            else:
                assert ptr(a)==0x64df480 and r['rdi']==72*n
                r['rax']=arena
                calls[pc]+=1
            continue
'''+body[body.index('        width='):]
exec(body)
calls={0x3db0fbb:0,0x3db108b:0,0x3db0ef0:0}
data,expected=bytearray(),bytearray()
cases=live=releases=0
for n in [0,1,2,5,11,12,17,25,30,31,32,64,129,257]:
    image=bytearray(pack('<5Q',1<<63,0,0,0,0))
    if n:
        image=ph.bulk.bulk(b''.join(ph.entry(k,k-10) for k in range(min(n,64))),0)
        for k in range(64,n):
            image=ph.insert(image,k,ph.entry(k,k-10)[8:])
    rows=[(node,slot) for node,h,slot,key in cursor.drain(image) if node]
    for marker in (range(n+1) if n<=64 else [0,5,11,n//2,n-1,n]):
        mem=image.copy()
        if marker<n:
            node,slot=rows[marker]
            pack_into('<I',mem,node+slot*64,2)
        data+=pack('<Q',len(mem))+mem
        it=len(mem)
        root,height=unpack_from('<2Q',mem,8)
        arena=it+1024
        mem+=bytearray(1024+72*n)
        pack_into('<9Q',mem,it,int(bool(root)),0,root,height,int(bool(root)),0,root,height,n)
        events=[]
        propagate(events,code,0x3db0eb0,0x3db10a7,mem,rdi=it+80,rsi=it,rsp=it+512)
        cap,ptr,length=unpack_from('<3Q',mem,it+80)
        assert (cap,ptr,length)==(n,arena if n else 8,marker)
        for _,node,size,_ in events:
            expected+=pack('<2Q',node,size)
        expected+=pack('<3Q',cap,0,length)+mem[ptr:ptr+72*length]
        cases+=1
        live+=length
        releases+=len(events)
run=subprocess.run([sys.argv[1]],input=data,capture_output=True,check=True)
if run.stdout!=expected:
    a,b=run.stdout,expected
    i=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
    raise AssertionError((i,a[i:i+8].hex(),b[i:i+8].hex()))
print(json.dumps(dict(cases=cases,live=live,releases=releases,bytes=len(expected),
    collect_next=calls[0x3db0fbb],cleanup_next=calls[0x3db108b],allocations=calls[0x3db0ef0],
    inputs=hashlib.sha256(data).hexdigest(),output=hashlib.sha256(expected).hexdigest())))
