#!/usr/bin/env python3
"""Packet-specific static qualification; no captured execution/emulation."""
from pathlib import Path
import argparse,hashlib,json,re,struct,subprocess,sys
P=Path(__file__).resolve().parent;R=P.parents[2];sys.path.insert(0,str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,__version__
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
SPEC=json.loads((P/'scope.json').read_text());TARGET=R/'artifacts/node/115/hl-node'
def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(v,m):
 if not v:raise ValueError(m)
def sha(d):return hashlib.sha256(d).hexdigest()
def dump(x):return json.dumps(x,indent=2,sort_keys=True)+'\n'
def check_pins(read):
 for v in SPEC['anchors']:need(read(v['va'],len(bytes.fromhex(v['raw'])))==bytes.fromhex(v['raw']),'semantic anchor')
def collect(d,native=False):
 need(sha(d)==SPEC['target_sha256'],'wrong capture');ss=sections(d)
 def read(a,n):
  hit=[s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']];need(len(hit)==1,'VA mapping');s=hit[0];o=s['offset']+a-s['address'];return d[o:o+n]
 _,fs=eh_frame_records(d,ss);md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 owners=[];calls=[];branches=[];rip=set();exports={};presentation=[]
 for scope in SPEC['ranges']:
  a,b=scope['start'],scope['end'];f=[f for f in fs if f['start']<b and a<f['end']];need(len(f)==1 and (f[0]['start'],f[0]['end'])==(a,b),'FDE boundary');f=f[0];body=read(a,b-a);need(sha(body)==scope['sha256'],'body digest');ins=list(md.disasm(body,a));need(b''.join(bytes(i.bytes) for i in ins)==body,'complete partition');bounds={i.address for i in ins}
  for i in ins:
   for op in i.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:rip.add(i.address+i.size+op.mem.disp)
   if i.mnemonic in ['call','jmp'] or i.mnemonic.startswith('j'):
    op=i.operands[0];r={'site':hex(i.address),'op':i.mnemonic,'raw':bytes(i.bytes).hex()}
    if op.type==X86_OP_IMM:r['target']=hex(op.imm)
    elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:r['slot']=hex(i.address+i.size+op.mem.disp)
    else:r['indirect']=i.op_str
    (calls if i.mnemonic=='call' else branches).append(r)
  frames={}
  for k in ['fde','cie']:
   va=f[k];n=struct.unpack('<I',read(va,4))[0]+4;frames[k]={'va':hex(va),'raw':read(va,n).hex()}
  if not native:presentation.extend(hex(i.address) for i in ins if bytes(i.bytes).startswith(b'\xf0'))
  owners.append({'start':hex(a),'end':hex(b),'sha256':sha(body),'role':scope['role'],'bytes':len(body),'instructions':len(ins),'unwind':frames,'lsda':hex(f['lsda']) if f['lsda'] else None})
  if native:
   expected=[(i.address,bytes(i.bytes)) for i in ins]
   for name,cmd in [('gnu',['objdump','-d','-M','intel','--insn-width=16']),('llvm',['llvm-objdump','-d','--x86-asm-syntax=intel'])]:
    text=subprocess.check_output([*cmd,f'--start-address={a}',f'--stop-address={b}',str(TARGET)],text=True);rows=[]
    for line in text.splitlines():
     m=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)',line)
     if m:rows.append((int(m[1],16),bytes.fromhex(m[2])))
    if name=='llvm':
     joined=[];at=0
     while at<len(rows):
      if rows[at][1]==b'\xf0':
       need(at+1<len(rows) and rows[at+1][0]==rows[at][0]+1,'standalone lock continuity')
       presentation.append(hex(rows[at][0]));joined.append((rows[at][0],rows[at][1]+rows[at+1][1]));at+=2
      else:joined.append(rows[at]);at+=1
     rows=joined
    need(rows==expected,'native partition '+name);exports[f'{a:x}.{name}.txt']=text.replace(str(TARGET),'<authenticated-node115>')
 check_pins(read)
 rip.update(SPEC.get('extra_slots',[]))
 rela=next(s for s in ss if s['name']=='.rela.dyn');bindings=[]
 dyn=next(s for s in ss if s['name']=='.dynsym');st=next(s for s in ss if s['name']=='.dynstr');symbols=[]
 for o in range(dyn['offset'],dyn['offset']+dyn['size'],24):
  no=struct.unpack_from('<I',d,o)[0];start=st['offset']+no;symbols.append(d[start:d.index(b'\x00',start)].decode())
 for o in range(rela['offset'],rela['offset']+rela['size'],24):
  slot,info,addend=struct.unpack_from('<QQq',d,o)
  if slot in rip:bindings.append({'slot':hex(slot),'info':info,'addend':hex(addend),'raw':d[o:o+24].hex(),'symbol':symbols[info>>32]})
 if native:
  t=subprocess.check_output(['readelf','-wf',str(TARGET)],text=True);blocks=[v for v in t.split('\n\n') if any(f"pc={x['start']:016x}..{x['end']:016x}" in v for x in SPEC['ranges'])];need(len(blocks)==len(owners),'native FDE');exports['frames.txt']='\n\n'.join(blocks)+'\n'
 return {'target_sha256':sha(d),'coordinate_system':'ELF VA, no masks','owners':owners,'llvm_standalone_lock_prefixes_joined':presentation,'calls':calls,'branches':branches,'bindings':bindings,'anchors':SPEC['anchors'],'limits':'Complete normalized two-input timespec difference; caller atomic/wake behavior, clock execution, raw-invalid timestamps, native panic/layout ABI and captured execution excluded.'},exports
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--freeze',action='store_true');args=ap.parse_args();d=TARGET.read_bytes();r,e=collect(d,True)
 if args.freeze:
  (P/'records.json').write_text(dump(r))
  for n,t in e.items():(P/n).write_text(t)
 else:
  need(r==json.loads((P/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234),'record drift')
  for n,t in e.items():need(t==(P/n).read_text(),'native export drift '+n)
  # Public retained-record corruption controls, in addition to actual input
  # digest controls. These never execute a mutated captured instruction.
  for v in [d[:-1],bytes([d[0]^1])+d[1:]]:
   try:collect(v)
   except ValueError as err:need(str(err)=='wrong capture','identity rejection')
   else:raise ValueError('identity corruption accepted')
  ss=sections(d)
  for pin in SPEC['anchors']:
   a=pin['va'];n=len(bytes.fromhex(pin['raw']))
   def modified_read(va,size):
    sec=next(s for s in ss if s['type']!=8 and s['address']<=va and va+size<=s['address']+s['size']);off=sec['offset']+va-sec['address'];raw=bytearray(d[off:off+size])
    if va<=a+n-1<va+size:raw[a+n-1-va]^=1
    return bytes(raw)
   try:check_pins(modified_read)
   except ValueError:pass
   else:raise ValueError('anchor mutation accepted')
  print(dump({'anchor_mutations_rejected':len(SPEC['anchors']),'owners':len(r['owners']),'bytes':sum(x['bytes'] for x in r['owners']),'instructions':sum(x['instructions'] for x in r['owners']),'native_partitions':'GNU = Capstone = LLVM after recorded standalone-lock presentation joining','identity_controls_rejected':2,'execution_or_emulation':False,'python':sys.version.split()[0],'capstone':__version__}))
