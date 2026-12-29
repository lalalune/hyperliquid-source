#!/usr/bin/env python3
"""MIT. Static artifact validation and offline compilation; never runs captured code."""
import hashlib,io,json,subprocess,sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x4ecde40; END=0x4ecde88
WORK=ROOT/'work/diagnostic-drop-replay'; WORK.mkdir(parents=True,exist_ok=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,stderr=subprocess.STDOUT).decode()
def decode(b,base):
 c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
 ins=list(c.disasm(b,base));assert sum(i.size for i in ins)==len(b)
 return ins
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==DIGEST
elf=ELFFile(io.BytesIO(blob))
def read(va,n):
 for s in elf.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
   off=s['sh_offset']+va-s['sh_addr'];return blob[off:off+n]
 raise AssertionError(hex(va))
_,fdes=eh_frame_records(blob)
def fde(start,end):
 fs=[f for f in fdes if f['start']==start];assert len(fs)==1 and fs[0]['end']==end
 return fs[0]
f=fde(BASE,END);native=read(BASE,END-BASE)
rels={r['r_offset']:(r['r_info_type'],r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
for slot,dest in [(0x649e448,BASE),(0x64df4a0,0x635de30),(0x64df480,0x6355830)]:assert rels[slot]==(8,dest)
gcc=elf.get_section_by_name('.gcc_except_table')
lsda=decode_lsda(gcc.data(),f['lsda'],gcc['sh_addr'])
assert lsda['header']['lpstart_encoding']==255
assert any(s['start_offset']<=0x11<s['start_offset']+s['byte_length'] and s['landing_pad']=='0x2d' and s['action']==0 for s in lsda['call_sites'])
# Target call destinations are checked, not just hidden by normalization.
def normalize(raw,base,source_rels=None):
 ins=decode(raw,base); indices={i.address:k for k,i in enumerate(ins)};out=[]
 for i in ins:
  if i.mnemonic in ('call','jmp'):
   if source_rels is not None:
    hits=[r for r in source_rels if i.address<=r['offset']<i.address+i.size]
    assert len(hits)==1
    r=hits[0];assert r['addend']==-4
    assert r['type']==(4 if r['symbol']=='_Unwind_Resume' else 9)
    role=r['symbol'];assert role in ('drop_backtrace','release_object','_Unwind_Resume')
   elif i.operands[0].type==X86_OP_IMM:
    role={0x582ae20:'drop_backtrace',0x63f0a50:'_Unwind_Resume'}[i.operands[0].imm]
   else:
    m=i.operands[0].mem;assert m.base==X86_REG_RIP
    assert i.address+i.size+m.disp==0x64df4a0
    role='release_object'
   out.append(i.mnemonic+' '+role)
  elif i.mnemonic.startswith('j'):
   out.append(i.mnemonic+' instruction '+str(indices[i.operands[0].imm]))
  else:out.append(i.mnemonic+' '+i.op_str)
 return out
expected=normalize(native,BASE)
objects=[];source=None;source_rels=None
for k in range(2):
 obj=WORK/f'recovery{k}.o'
 run(['rustc','+1.95.0','--edition=2024','--crate-type=lib','--emit=obj','-O','-C','panic=unwind',str(HERE/'recovery.rs'),'-o',str(obj)])
 raw=obj.read_bytes();objects.append(sha(raw));e=ELFFile(io.BytesIO(raw));source=e.get_section_by_name('.text.diagnostic_drop').data()
 sym=e.get_section_by_name('.symtab').get_symbol_by_name('diagnostic_drop');assert len(sym)==1 and sym[0]['st_size']==len(source)
 rs=e.get_section_by_name('.rela.text.diagnostic_drop');syms=e.get_section(rs['sh_link'])
 source_rels=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name} for r in rs.iter_relocations()]
 assert normalize(source,0,source_rels)==expected
assert objects[0]==objects[1]
source_lsda=decode_lsda(e.get_section_by_name('.gcc_except_table.diagnostic_drop').data(),0,0)
assert source_lsda['call_sites'][0]=={'index':0,'start_offset':17,'byte_length':6,'landing_pad':'0x2e','action':0}
assert normalize(source,0,source_rels)[15:]==expected[15:]
caller_fde=fde(0x5ab2680,0x5ab2e59)
caller_lsda=decode_lsda(gcc.data(),caller_fde['lsda'],gcc['sh_addr'])
ingress=[s for s in caller_lsda['call_sites'] if s['landing_pad']=='0x6ed']
assert ingress==[{'index':12,'start_offset':1302,'byte_length':51,'landing_pad':'0x6ed','action':0}]
# This protected range contains two direct calls; both unwind to the tag guard.
protected=decode(read(0x5ab2b96,51),0x5ab2b96)
assert [i.operands[0].imm for i in protected if i.mnemonic=='call']==[0x5c842e0,0x5c84210]

# Fail closed on all target byte changes, including resolved destinations.
rejected=0
for off in range(len(native)):
 b=bytearray(native);b[off]^=1
 try:assert normalize(bytes(b),BASE)==expected
 except (AssertionError,KeyError,IndexError):rejected+=1
 else:raise AssertionError(('unrejected target byte',off))
# Source operand changes and relocation redirection are independent controls.
for r in source_rels:
 changed=[dict(x) for x in source_rels];changed[source_rels.index(r)]['symbol']='incorrect_helper'
 try:normalize(source,0,changed)
 except AssertionError:pass
 else:raise AssertionError('relocation redirect accepted')
# FDE-validated selected chains: constructor table -> connector result -> caller cleanup.
chains={
 0x5ab4153:(0x5ab3b90,0x5ab4386,0x11),
 0x5ab4164:(0x5ab3b90,0x5ab4386,3),
 0x5ab418a:(0x5ab3b90,0x5ab4386,8),
 0x5ab41f5:(0x5ab3b90,0x5ab4386,0x10),
 0x4ece20b:(0x4ece1f0,0x4ece223,14),
 0x4ece535:(0x4ece530,0x4ece5db,0xc),
 0x4ece575:(0x4ece530,0x4ece5db,0x2c),
 0x5ab2ad7:(0x5ab2680,0x5ab2e59,8),
 0x5ab2d70:(0x5ab2680,0x5ab2e59,15),
}
rows=[]
for addr,(start,end,n) in chains.items():
 fde(start,end);whole=decode(read(start,end-start),start);assert addr in {i.address for i in whole}
 chunk=decode(read(addr,n),addr)
 rows.append({'start':hex(addr),'fde':[hex(start),hex(end)],'bytes':read(addr,n).hex(),'instructions':[i.mnemonic+' '+i.op_str for i in chunk]})
# Raw comparisons are complete unequal extents. No placement or patched bytes.
record={'target_sha256':DIGEST,'target_fde':[hex(BASE),hex(END)],'target_sha256_body':sha(native),
 'target_bytes':native.hex(),'source_bytes':source.hex(),'source_lsda':source_lsda,'caller_cleanup_ingress':ingress,'caller_lsda_va':hex(caller_fde['lsda']),'target_length':len(native),'source_length':len(source),'source_sha256_body':sha(source),
 'object_sha256_two_builds':objects,'comparison':'extent-mismatch','normalized_instructions':expected,
 'source_relocations':source_rels,'target_lsda':lsda,'target_lsda_va':hex(f['lsda']),
 'table_relocations':{hex(s):[t,hex(a)] for s,(t,a) in rels.items() if s in (0x649e448,0x64df4a0,0x64df480)},
 'chains':rows,'target_byte_controls':rejected,'redirected_relocations_rejected':len(source_rels),
 'compiler':run(['rustc','+1.95.0','--version']).strip()}
path=HERE/'observations.json'
if '--record' in sys.argv:path.write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
else:assert record==json.loads(path.read_text(encoding="utf-8"))
run(['rustc','+1.95.0','--edition=2024','--test',str(HERE/'recovery.rs'),'-o',str(WORK/'tests')])
print(run([str(WORK/'tests')]).strip())
print(f'PASS: {len(native)} target / {len(source)} source bytes, {len(expected)} role-normalized instructions; {rejected} target corruptions and {len(source_rels)} relocation redirects rejected')
print('Two identical offline objects; target digest, FDE, LSDA and producer chains checked. Extent mismatch; no identity credit.')
