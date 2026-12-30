"""Static joins and selected dvp stream controls; MIT. No target execution."""
import hashlib,json,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va,relative_relocations,rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
def native():
 for name,digest in json.loads((P/'source-hashes.json').read_text(encoding="utf-8")).items():
  assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest, name
 d=(ROOT/'artifacts/node/115/hl-node').read_bytes(); e=json.loads((P/'native.json').read_text(encoding="utf-8"))
 assert hashlib.sha256(d).hexdigest()==e['target_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
 s,h=unwind_index(d); _,f=eh_frame_records(d,s); ix={(x['start'],x['fde']) for x in h}
 bounds={(x['start'],x['end']) for x in f if (x['start'],x['fde']) in ix}
 for w in e['windows']:
  a,b=int(w['va'],16),int(w['end'],16); lo,hi=[int(x,16) for x in w['fde']]
  assert (lo,hi) in bounds and lo<=a<b<=hi
  raw=bytes.fromhex(w['bytes']); assert len(raw)==b-a and read_va(d,a,b-a)==raw
  for k in (0,len(raw)//2,len(raw)-1):
   bad=bytearray(raw); bad[k]^=1; assert read_va(d,a,len(raw))!=bad
 r=relative_relocations(d)
 expected={0x648c9e8:0x450e330,0x648e258:0x3d3bc50,0x648e208:0x14199b0,0x64798f0:0x44e7f20,0x648cb50:0x14199b0,0x648a328:0x141bb50}
 assert e['relocations']=={hex(a):hex(b) for a,b in expected.items()}
 for a,b in expected.items(): assert r[a]==b and r[a]!=(b^1)
 for a,b in [(0x5afbb7c,0x5281fd0),(0x450e4ce,0x41ae280),(0x3d3bcab,0x41ae280),(0x44e7ff7,0x41ad070),(0x5282120,0x5305ca0),(0x528217e,0x5305ca0)]:
  assert rip_target(d,a,bytes.fromhex('e8'),5)==b
 for a,b,op in [(0x44e70d7,0x648c9d0,'488d05'),(0x450e42e,0x648e240,'488d0d'),(0x450e49b,0x648e1f0,'488d0d')]:
  assert rip_target(d,a,bytes.fromhex(op),7)==b
 assert read_va(d,0x93e52d,3)==b'dvp'
 for a,raw in [(0x44e70ce,'488d4760'),(0x450e42a,'4983c550'),(0x41ae2a9,'48837f1002'),(0x41ad099,'48837f1005')]:
  assert read_va(d,a,len(bytes.fromhex(raw))).hex()==raw
 print('PASS 12 FDE-contained windows; 36 byte corruption controls; 6 relocation controls; checkpoint/root/helper joins')
def offsets(cap,head,n):
 """Model two ranges at 450e3c0..412, independent of modular oracle."""
 if not (0<=n<=cap and ((cap==0 and head==0) or 0<=head<cap)): raise ValueError('synthetic deque')
 if n==0: return []
 start=head-(cap if head>=cap else 0); available=cap-start
 end,second=(cap,n-available) if n>available else (start+n,0)
 return [i*80 for i in range(start,end)]+[i*80 for i in range(second)]
def project(memory,cap,head,n):
 order=offsets(cap,head,n)
 if len(memory)!=80*cap: raise ValueError('synthetic backing')
 result={(8,2,1):struct.pack('<Q',n)}
 if n:
  for child,off,width in [(0,16,8),(1,24,8),(3,32,8),(4,40,32)]:
   result[(8,2,0,1,child)]=b''.join(memory[a+off:a+off+width] for a in order)
 return result
def controls():
 count=0
 for cap in range(17):
  for head in range(max(1,cap)):
   for n in range(cap+1):
    memory=bytes((i*37+i//80*19)%256 for i in range(cap*80))
    expected=[((head+i)%cap)*80 for i in range(n)]
    assert offsets(cap,head,n)==expected
    rows=project(memory,cap,head,n); assert rows[(8,2,1)]==n.to_bytes(8,'little')
    for child,off,width in [(0,16,8),(1,24,8),(3,32,8),(4,40,32)]:
     key=(8,2,0,1,child)
     if n: assert rows[key]==b''.join(memory[a+off:a+off+width] for a in expected)
     else: assert key not in rows
    poison=bytearray(memory)
    for a in range(0,len(memory),80):
     for i in list(range(16))+list(range(72,80)): poison[a+i]^=255
    assert project(poison,cap,head,n)==rows
    count+=1
 cap,head,n=4,3,3
 memory=bytes((i//80*53+i%80)%256 for i in range(80*cap)); rows=project(memory,cap,head,n)
 assert rows!=project(memory,cap,0,n)
 assert rows[(8,2,0,1,0)]!=b''.join(sorted(memory[a+16:a+24] for a in offsets(cap,head,n)))
 assert rows[(8,2,0,1,0)]!=rows[(8,2,0,1,1)]
 assert rows[(8,2,1)]!=n.to_bytes(8,'big')
 limit=((1<<63)-8)//16
 for value,ok in [(0,True),(1,True),(limit,True),(limit+1,False),(1<<60,False),((1<<64)-1,False)]:
  assert (value>>60==0 and ((value<<4)&((1<<64)-1))<=(1<<63)-8)==ok
 for args in [(0,1,0),(2,0,3),(2,-1,1),(2,2,1),(2,0,-1)]:
  try: offsets(*args)
  except ValueError: pass
  else: raise AssertionError(args)
 print(f'PASS {count} empty/full/wrapped shapes; projection/padding/order/count controls; 6 allocation boundaries; 5 synthetic-domain rejections')
 print(json.dumps({'synthetic_wrapped_sample':{'capacity':cap,'head':head,'length':n},'leaves':[{'path':k,'preimage_hex':v.hex()} for k,v in rows.items()]},indent=2))
if __name__=='__main__': native(); controls()
