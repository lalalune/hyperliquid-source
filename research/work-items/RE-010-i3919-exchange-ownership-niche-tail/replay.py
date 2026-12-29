#!/usr/bin/env python3
"""MIT. Static target inspection; only independently compiled Rust probes execute."""
import hashlib, io, json, re, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x5b20e00,0x5b20ec8
N=1<<63
MASK=(1<<64)-1
sha=lambda b:hashlib.sha256(b).hexdigest()
# Instruction anchors for the entire selector, both payloads, release, and unwind.
FACTS={
0x07:'movabs r14, 0x8000000000000000',0x11:'mov rax, qword ptr [rdi]',
0x14:'mov rcx, rax',0x17:'xor rcx, r14',0x1a:'test rax, rax',
0x1d:'mov eax, 1',0x22:'cmovs rax, rcx',0x26:'test rax, rax',
0x29:'je 0x5b20e4c',0x2b:'cmp rax, 1',0x2f:'jne 0x5b20e83',
0x31:'mov rdi, rbx',0x34:'call 0x5b1e430',
0x39:'mov rsi, qword ptr [rbx + 0xa8]',0x40:'mov eax, 0xa8',
0x45:'cmp rsi, r14',0x48:'jne 0x5b20e66',0x4a:'jmp 0x5b20e83',
0x4c:'lea rdi, [rbx + 8]',0x50:'call 0x5b1e430',
0x55:'mov rsi, qword ptr [rbx + 0xb0]',0x5c:'mov eax, 0xb0',
0x61:'cmp rsi, r14',0x64:'je 0x5b20e83',0x66:'test rsi, rsi',
0x69:'je 0x5b20e83',0x6b:'mov rdi, qword ptr [rbx + rax + 8]',
0x70:'shl rsi, 5',0x74:'xor edx, edx',0x8a:'ret',
0x8b:'mov r14, rax',0x8e:'mov rsi, qword ptr [rbx + 0xb0]',
0x95:'mov eax, 0xb8',0x9a:'jmp 0x5b20eab',0x9c:'mov r14, rax',
0x9f:'mov rsi, qword ptr [rbx + 0xa8]',0xa6:'mov eax, 0xb0',
0xab:'test rsi, rsi',0xae:'jle 0x5b20ec0',
0xb0:'mov rdi, qword ptr [rbx + rax]',0xb4:'shl rsi, 5',
0xb8:'xor edx, edx',0xc0:'mov rdi, r14',0xc3:'call 0x63f0a50'}

def run(args,stdin=None):
 p=subprocess.run(args,cwd=ROOT,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 assert p.returncode==0,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout.strip()

def dis(b,a):
 cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
 ins=list(cs.disasm(b,a));assert sum(x.size for x in ins)==len(b)
 return [{'va':hex(x.address),'bytes':x.bytes.hex(),'text':(x.mnemonic+' '+x.op_str).strip()} for x in ins]

def check_body(b):
 assert len(b)==200
 rows={int(x['va'],16)-START:x for x in dis(b,START)}
 for off,text in FACTS.items():assert rows[off]['text']==text,(hex(off),rows.get(off))
 for off,opcode,slot in [(0x7d,b'\xff\x25',0x64df4a0),(0xba,b'\xff\x15',0x64df4a0)]:
  assert b[off:off+2]==opcode
  assert START+off+6+struct.unpack_from('<i',b,off+2)[0]==slot
 return rows

def table_check(d):
 h=d['header'];assert (h['lpstart_encoding'],h['ttype_encoding'],h['call_site_encoding'])==(255,255,1)
 actual=[(r['start_offset'],r['byte_length'],int(r['landing_pad'],16),r['action']) for r in d['call_sites']]
 assert actual==[(0x31,8,0x9c,0),(0x50,5,0x8b,0),(0x55,0x73,0,0)]
 return actual

def fixtures():
 # Oracle follows the checked target selector and its separate normal/cleanup predicates.
 # Negative capacities are synthetic mock-only controls, never passed to a native free.
 tags=[0,1,17,N-1,N,N+1,N+2,MASK]
 caps=[0,1,2,7,(N-1)//32,N,N+1,MASK]
 cases=[]
 for tag in tags:
  selector=(tag^N) if tag&N else 1
  for cap in caps:
   for panic in [0,1]:
    for mutation in [None,0,7,N]:
     events=[]
     if selector in [0,1]:
      offset=8 if selector==0 else 0
      events.append(f'D:{offset}')
      final=cap if mutation is None else mutation
      release=(0<final<N) if panic else (final not in [0,N])
      if release:events.append(f'F:4656:{(final<<5)&MASK}')
      events.append('U' if panic else 'R')
     else:events.append('R')
     cases.append((f'{tag} {cap} {panic} {"-" if mutation is None else mutation}', ';'.join(events)))
 return cases

def object_record(path):
 with open(path,'rb') as f:
  e=ELFFile(f);s=e.get_section_by_name('.text.drop_niche_tail')
  rr=e.get_section_by_name('.rela.text.drop_niche_tail');sy=e.get_section(rr['sh_link'])
  rel=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sy.get_symbol(r['r_info_sym']).name} for r in rr.iter_relocations()]
  ls=e.get_section_by_name('.gcc_except_table.drop_niche_tail').data()
  return {'bytes':s.data().hex(),'sha256':sha(s.data()),'length':s.data_size,'relocations':rel,'lsda_hex':ls.hex()}

def main():
 b=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(b)==PIN
 ss=sections(b)
 def read(a,n):
  s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
  o=s['offset']+a-s['address'];return b[o:o+n]
 _,fs=eh_frame_records(b,ss);by={r['start']:r for r in fs}
 f=by[START];assert f['end']==END and f['lsda']==0x3f34c4
 body=read(START,END-START);rows=check_body(body)
 gcc=next(s for s in ss if s['name']=='.gcc_except_table')
 gb=read(gcc['address'],gcc['size']);ld=decode_lsda(gb,f['lsda'],gcc['address']);table=table_check(ld)
 boundaries=[]
 for lo,n,lp,_ in table:
  for a in [lo-1,lo,lo+n-1,lo+n]:
   matches=[(x,y,z) for x,y,z,_ in table if x<=a<x+y]
   assert len(matches)<=1
   assert ((lo,n,lp) in matches)==(lo<=a<lo+n)
   boundaries.append([hex(START+a),[list(row) for row in matches]])
 for call,landing in [(0x34,0x9c),(0x50,0x8b)]:
  assert next(lp for lo,n,lp,_ in table if lo<=call<lo+n)==landing
 assert dis(read(0x5b0cc70,4),0x5b0cc70)[0]['text']=='add rbx, 8'
 assert dis(read(0x5b0cc85,5),0x5b0cc85)[0]['text']=='jmp 0x5b20e00'
 jt=read(0x93d328,32);dest=[0x93d328+v for v in struct.unpack('<8i',jt)]
 assert dest[1]==0x5b0cc70
 # Pin selector, jump-table access, and direct upstream chain independently of old packets.
 windows=[(0x5b0cb31,0x2a),(0x5b0cc70,0x1a),(0x555e052,13),(0x5b4b330,5),(0x5b4b35f,5)]
 w=[{'start':hex(a),'instructions':dis(read(a,n),a)} for a,n in windows]
 wt={int(i['va'],16):i['text'] for x in w for i in x['instructions']}
 for a,t in {0x5b0cb34:'sub rcx, 2',0x5b0cb38:'mov eax, 7',0x5b0cb3d:'cmovae rax, rcx',0x5b0cb41:'cmp rax, 7',0x5b0cb45:'ja 0x5b0cc8a',0x5b0cb4b:'lea rcx, [rip - 0x51cf82a]',0x5b0cb52:'movsxd rax, dword ptr [rcx + rax*4]',0x5b0cb56:'add rax, rcx',0x5b0cb59:'jmp rax',0x555e05a:'call 0x5b4b300',0x5b4b330:'call 0x5b0cb20',0x5b4b35f:'call 0x5b0cb20'}.items():assert wt[a]==t,(hex(a),wt[a])
 elf=ELFFile(io.BytesIO(b));rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 alloc=rel[0x64df4a0];assert alloc['r_info_type']==8 and alloc['r_addend']==0x635de30
 p=read(0x63f0a50,6);assert p[:2]==b'\xff\x25';got=0x63f0a56+struct.unpack_from('<i',p,2)[0]
 jr=next(r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset']==got)
 assert elf.get_section_by_name('.dynsym').get_symbol(jr['r_info_sym']).name=='_Unwind_Resume'
 controls=0
 for off in [*FACTS,0x7d,0xba]:
  bad=bytearray(body);bad[off]^=1
  try:check_body(bad)
  except (AssertionError,KeyError):controls+=1
  else:raise AssertionError(f'anchor mutation accepted {off:x}')
 for i in range(3):
  bad=json.loads(json.dumps(ld));bad['call_sites'][i]['landing_pad']='0x83'
  try:table_check(bad)
  except AssertionError:controls+=1
  else:raise AssertionError('landing pad mutation accepted')
 cases=fixtures();stdin='\n'.join(x for x,_ in cases)+'\n';expected=[y for _,y in cases]
 src=(HERE/'helper.rs').read_text(encoding="utf-8")
 flags=['-C','opt-level=3','-C','panic=unwind']
 work=ROOT/'work';work.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='niche-tail-',dir=work) as td:
  tmp=Path(td);builds=[]
  for name in ['a','different/path/b']:
   d=tmp/name;d.mkdir(parents=True);(d/'helper.rs').write_text(src, encoding="utf-8")
   run(['rustc','+1.95.0','--crate-name','niche_tail','--crate-type','lib','--emit=obj',*flags,str(d/'helper.rs'),'-o',str(d/'out.o')])
   builds.append(object_record(d/'out.o'))
  assert builds[0]==builds[1]
  run(['rustc','+1.95.0','--cfg','probe',*flags,str(HERE/'helper.rs'),'-o',str(tmp/'probe')])
  actual=run([str(tmp/'probe')],stdin).splitlines();assert actual==expected
  mutations={
   'wrong_element_size':src.replace('wrapping_mul(32)','wrapping_mul(16)'),
   'wrong_payload_offset':src.replace('tag == NICHE { 1 }','tag == NICHE { 0 }'),
   'zero_capacity_cleanup':src.replace('(cap as i64) > 0','(cap as i64) >= 0'),
   'release_absent_tail':src.replace('cap != NICHE && cap != 0','cap != 0')}
  mutation_counts={}
  for name,bad in mutations.items():
   assert bad!=src
   path=tmp/(name+'.rs');path.write_text(bad, encoding="utf-8")
   run(['rustc','+1.95.0','--cfg','probe',*flags,str(path),'-o',str(tmp/name)])
   result=subprocess.run([str(tmp/name)],input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   actual=result.stdout.splitlines()
   count=sum(a!=e for a,e in zip(actual,expected))
   assert (result.returncode==0 and len(actual)==len(expected) and count>0) or (name=='wrong_payload_offset' and result.returncode==101)
   mutation_counts[name]={'exit':result.returncode,'output_rows':len(actual),'differing_rows':count,'descriptor_invariant_rejected':result.returncode==101}
  built=builds[0];raw=bytes.fromhex(built['bytes'])
  record={'target_sha256':PIN,'source_sha256':sha(src.encode()),'fde':f,
   'target_body_sha256':sha(body),'target_disassembly':list(rows.values()),
   'lsda':ld,'lsda_hex':read(f['lsda'],18).hex(),'lsda_boundary_controls':boundaries,
   'ownership_chain_fdes':[by[a] for a in [0x555d440,0x5b4b300,0x5b0cb20,0x5b1e430]],
   'ownership_windows':w,'outer_jump_table_va':'0x93d328','outer_jump_table_hex':jt.hex(),'outer_jump_destinations':[hex(x) for x in dest],
   'allocator_slot':{'va':'0x64df4a0','type':8,'addend':'0x635de30'},'unwind_import':'_Unwind_Resume',
   'source_object':built,'source_disassembly':dis(raw,0),
   'comparison':{'target_bytes':len(body),'source_bytes':len(raw),'complete_raw_equal':body==raw,'classification':'extent-mismatch' if len(body)!=len(raw) else 'unmatched','masks':[], 'prefix_equal_bytes_diagnostic_only':sum(a==c for a,c in zip(body,raw)), 'two_builds_equal':True},
   'probe_cases':len(cases),'fixture_input_sha256':sha(stdin.encode()),'fixture_output_sha256':sha(('\n'.join(expected)+'\n').encode()),'source_mutation_rejections':mutation_counts,'static_anchor_and_lsda_controls':controls,
   'rustc':run(['rustc','+1.95.0','--version']),'capstone':capstone.__version__,'python':sys.version.split()[0]}
 if '--write' in sys.argv:(HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
 else:assert record==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'saved observations differ'
 print(f'PASS #115: complete 200-byte target decode; 3 LSDA rows; {len(boundaries)} boundary checks; {controls} anchor/LSDA negative controls')
 print(f'PASS independent Rust: {len(cases)} static-oracle trace cases; four source mutations rejected; two fresh builds agree')
 print(f'COMPARISON: target 200 bytes, source {len(raw)} bytes; {record["comparison"]["classification"]}; no masks or identity credit')
 print('Only authored Rust probe executed; target, opaque prefix destructor and allocator not executed.')
if __name__=='__main__':main()
