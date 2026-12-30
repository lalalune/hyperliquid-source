#!/usr/bin/env python3
"""Static concrete boxed I/O-error construction/vtable/ownership evidence; no capture or allocator execution."""
import argparse,hashlib,json,re,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
PACKET=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,__version__ as capstone_version
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES={'borrowed_message_constructor': (96927904, 96928169), 'tagged_error_drop': (96947088, 96947294), 'bare_box_drop': (96947296, 96947441), 'selected_string_drop': (96948816, 96948837), 'open_options_caller_context': (97087584, 97088038)}
BINDINGS={105776976: 96927904, 105660792: 96948816, 105772160: 104159280, 105772176: 21094993, 105772184: 21095012, 105772192: 104193584}
IMPORTS={0x64df508:'memcpy',0x64ec8c8:'open64',0x64dffc8:'__errno_location'}
def require(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(v):return json.dumps(v,indent=2,sort_keys=True)+'\n'
class Image:
 def __init__(self,b):self.b=b;self.ss=sections(b)
 def offset(self,a,n):
  hits=[s for s in self.ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
  require(n>=0 and len(hits)==1,'ambiguous VA');s=hits[0];return s['offset']+a-s['address']
 def read(self,a,n):
  o=self.offset(a,n);return self.b[o:o+n]
def obligations(im,only=None):
 scope=json.loads((PACKET/'scope.json').read_text(encoding="utf-8"));require(scope['target_sha256']==SHA,'wrong scope target')
 if only is not None:require(sum(p['name']==only for p in scope['pins']+scope['data_pins'])==1,'unknown obligation')
 for p in scope['pins']+scope['data_pins']:
  if only is not None and p['name']!=only:continue
  want=bytes.fromhex(p['bytes']);require(im.read(int(p['va'],16),len(want))==want,'changed obligation: '+p['name'])
 return scope

def native_rows(text,join_lock=False):
 rows=[]
 for line in text.splitlines():
  match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)',line)
  if match:
   address=int(match[1],16);raw=bytes.fromhex(match[2])
   if join_lock and rows and rows[-1][1]==b'\xf0' and rows[-1][0]+1==address:rows[-1]=(rows[-1][0],b'\xf0'+raw)
   else:rows.append((address,raw))
 return rows

def imports(im):
 rel=next(s for s in im.ss if s['name']=='.rela.dyn')
 syms=next(s for s in im.ss if s['name']=='.dynsym');strings=next(s for s in im.ss if s['name']=='.dynstr')
 require(syms['size']%24==0 and rel['size']%24==0,'truncated symbols or relocations');found={}
 for o in range(rel['offset'],rel['offset']+rel['size'],24):
  a,info,add=struct.unpack_from('<QQq',im.b,o)
  if a in IMPORTS:
   require(a not in found,'duplicate imported writer');index=info>>32
   require(info&0xffffffff==6 and 0<index<syms['size']//24,'invalid import binding')
   so=syms['offset']+index*24;name=struct.unpack_from('<I',im.b,so)[0]
   require(name<strings['size'],'symbol name outside strings');start=strings['offset']+name;end=im.b.find(b'\0',start,strings['offset']+strings['size']);require(end>=0,'unterminated import')
   actual=im.b[start:end].decode();require(actual==IMPORTS[a],'changed import '+hex(a))
   found[a]={'slot':hex(a),'name':actual,'info':info,'symbol_index':index,'symbol_file_offset':hex(so),'symbol_bytes':im.b[so:so+24].hex(),'rela_file_offset':hex(o),'rela_bytes':im.b[o:o+24].hex()}
 require(set(found)==set(IMPORTS),'missing imported writer');return list(found.values())


def vtable_layout(im):
 base=0x64c4178
 require(struct.unpack('<QQ',im.read(base+8,16))==(24,8),'wrong concrete payload size/alignment')
 rel=next(sec for sec in im.ss if sec['name']=='.rela.dyn')
 for offset in range(rel['offset'],rel['offset']+rel['size'],24):
  slot=struct.unpack_from('<Q',im.b,offset)[0]
  require(slot not in [base+8,base+16],'unexpected fixed-field relocation')
 return {'va':hex(base),'payload_size':24,'payload_alignment':8,'fixed_fields_have_relocation_writer':False,'selected_drop_target':'0x5c75250','other_trait_methods':'not interpreted'}

def collect(data,native=False):
 require(len(data)==105896032 and sha(data)==SHA,'wrong capture')
 im=Image(data);scope=obligations(im);imported=imports(im);vtable=vtable_layout(im);_,frames=eh_frame_records(data,im.ss)
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 owners=[];calls=[];edges=[];exports={};rip_refs=set(BINDINGS);instruction_bounds={};allstarts=set()
 for role,(a,b) in RANGES.items():
  fs=[f for f in frames if f['start']<b and a<f['end']]
  require(len(fs)==1 and (fs[0]['start'],fs[0]['end'])==(a,b),'wrong FDE extent')
  f=fs[0];body=im.read(a,b-a);ins=list(md.disasm(body,a));rows=[(i.address,bytes(i.bytes)) for i in ins]
  require(b''.join(raw for _,raw in rows)==body,'incomplete decode');starts={i.address for i in ins};allstarts.update(starts);instruction_bounds[role]=starts
  leaders={a};local_edges=[]
  for i in ins:
   for op in i.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:rip_refs.add(i.address+i.size+op.mem.disp)
   if i.mnemonic.startswith('j'):
    op=i.operands[0];edge={'role':role,'site':hex(i.address),'op':i.mnemonic,'bytes':bytes(i.bytes).hex()}
    if op.type==X86_OP_IMM:
     dest=op.imm;edge['to']=hex(dest);edge['local']=a<=dest<b
     if edge['local']:require(dest in starts,'branch into instruction');leaders.add(dest)
    else:edge['dynamic']=i.op_str
    if i.mnemonic!='jmp' and i.address+i.size<b:leaders.add(i.address+i.size);edge['fallthrough']=hex(i.address+i.size)
    edges.append(edge);local_edges.append(edge)
   if i.mnemonic=='call':
    c={'role':role,'site':hex(i.address),'bytes':bytes(i.bytes).hex()};op=i.operands[0]
    if op.type==X86_OP_IMM:c['direct']=hex(op.imm)
    elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:c['slot']=hex(i.address+i.size+op.mem.disp)
    else:c['dynamic']=i.op_str
    calls.append(c)
  unwind={}
  for kind in ['fde','cie']:
   va=f[kind];length=struct.unpack('<I',im.read(va,4))[0]+4;unwind[kind]={'va':hex(va),'bytes':im.read(va,length).hex()}
  owners.append({'role':role,'start':hex(a),'end':hex(b),'length':len(body),'instructions':len(ins),'sha256':sha(body),'file_offset':hex(im.offset(a,b-a)),'unwind':unwind,'lsda':hex(f['lsda']) if f['lsda'] else None,'branch_leaders':[hex(x) for x in sorted(leaders)]})
  if native:
   for name,command in [('gnu',['objdump','-d','-M','intel','--insn-width=16']),('llvm',['llvm-objdump','-d','--x86-asm-syntax=intel'])]:
    text=subprocess.check_output([*command,f'--start-address={a}',f'--stop-address={b}',str(TARGET)],text=True)
    require(native_rows(text,join_lock=name=='llvm')==rows,name+' instruction partition mismatch '+role)
    exports[f'{a:x}.{name}.txt']=text.replace(str(TARGET),'<authenticated-node115>')
 rela=next(s for s in im.ss if s['name']=='.rela.dyn');require(rela['size']%24==0,'truncated relocation section');bindings={}
 for o in range(rela['offset'],rela['offset']+rela['size'],24):
  slot,info,add=struct.unpack_from('<QQq',data,o)
  if slot in rip_refs:
   require(slot not in bindings,'duplicate relocation writer');bindings[slot]={'slot':hex(slot),'info':info,'type':info&0xffffffff,'addend':hex(add),'rela_file_offset':hex(o),'bytes':data[o:o+24].hex()}
 for slot,want in BINDINGS.items():require(slot in bindings and bindings[slot]['info']==8 and int(bindings[slot]['addend'],16)==want,'wrong binding '+hex(slot))
 exception_sites=[]
 gcc=next(sec for sec in im.ss if sec['name']=='.gcc_except_table');gcc_blob=data[gcc['offset']:gcc['offset']+gcc['size']]
 for owner in owners:
  if owner['role'] not in ['borrowed_message_constructor','tagged_error_drop','bare_box_drop']:continue
  va=int(owner['lsda'],16);a=int(owner['start'],16);end=int(owner['end'],16);parsed=decode_lsda(gcc_blob,va,gcc['address'])
  require(parsed['header']['lpstart_encoding']==255 and parsed['header']['call_site_encoding']==1,'unsupported selected LSDA encoding')
  for row in parsed['call_sites']:
   lo=a+row['start_offset'];hi=lo+row['byte_length'];landing=int(row['landing_pad'],16)
   require(a<=lo<=hi<=end and (landing==0 or a+landing in instruction_bounds[owner['role']]),'LSDA extent or landing outside FDE instructions')
   row['start_va']=hex(lo);row['end_va']=hex(hi);row['landing_va']=hex(a+landing) if landing else None
   row['covered_call_sites']=[call['site'] for call in calls if call['role']==owner['role'] and lo<=int(call['site'],16)<hi]
  exception_sites.append({'owner':owner['role'],'lsda_va':hex(va),'parsed_call_site_table':parsed,'limits':'Call-site offsets/cleanup landings only. Action/type table execution and personality behavior are not interpreted.'})
 if native:
  text=subprocess.check_output(['readelf','-wf',str(TARGET)],text=True);blocks=[block for block in text.split('\n\n') if any(f'pc={a:016x}..{b:016x}' in block for a,b in RANGES.values())]
  require(len(blocks)==len(RANGES),'readelf extents disagree');exports['frames.txt']='\n\n'.join(blocks)+'\n'
 return {'target_sha256':SHA,'coordinate_system':'original ELF VA','owners':owners,'scope':scope,'calls':calls,'branches':edges,'relocation_writers':list(bindings.values()),'bindings':{hex(k):hex(v) for k,v in BINDINGS.items()},'imports':imported,'exception_sites':exception_sites,'selected_vtable':vtable,'limits':'Selected borrowed-message constructor, String trait-vtable and concrete destruction/lifetime closure. Allocator effects, action/type tables and unwind runtime remain boundaries.'},exports
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();require(not a.out.exists(),'output must be fresh');record,exports=collect(TARGET.read_bytes(),True);a.out.mkdir(parents=True);(a.out/'records.json').write_text(dump(record), encoding="utf-8")
 for name,text in exports.items():(a.out/name).write_text(text, encoding="utf-8")
 versions={'python':sys.version.split()[0],'capstone':capstone_version}
 for t in ['objdump','readelf','llvm-objdump']:
  lines=subprocess.check_output([t,'--version'],text=True).splitlines();versions[t]=next((l.strip() for l in lines if 'LLVM version' in l),lines[0])
 (a.out/'tools.json').write_text(dump(versions), encoding="utf-8");print(dump({'fdes':len(record['owners']),'bytes':sum(o['length'] for o in record['owners']),'instructions':sum(o['instructions'] for o in record['owners']),'calls':len(record['calls']),'branches':len(record['branches'])}))
