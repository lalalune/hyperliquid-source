#!/usr/bin/env python3
"""MIT. Static CFG/dependency replay; never executes or emulates target instructions."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import capstone
from capstone.x86 import X86_OP_IMM

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
p = HERE.parent / 'RE-008-i3926-consensus-ownership-qc-key-projectors/check.py'
spec = importlib.util.spec_from_file_location('prior', p)
prior = importlib.util.module_from_spec(spec); spec.loader.exec_module(prior)
need = prior.require
START, END = 0x4e2bbb0, 0x4e2c157
QC = 0x5acc370
EXPECTED = {
 0x4e2bbf5: 0x57e8d40, 0x4e2bde4: QC, 0x4e2be7f: QC,
 0x4e2bf91: 0x5ba6950, 0x4e2bfa3: 0x4dbffc0,
 0x4e2c149: 0x64df4a0, 0x4e2c152: 0x63f0a50,
}
# Exact decoded anchors establish selector offsets, shared payload destination,
# saturating successor, and exceptional vector deallocation element width.
ANCHORS = {
 0x4e2bbc7: ('movabs','r15, 0x8000000000000000'),
 0x4e2bbfa: ('mov','rcx, qword ptr [r14 + 0x18]'),
 0x4e2bbfe: ('lea','rbp, [r15 + 1]'),
 0x4e2bc02: ('lea','rax, [r14 + 0xa0]'),
 0x4e2bc09: ('lea','rdx, [r14 + 0x50]'),
 0x4e2bc1f: ('cmp','rcx, rbp'),
 0x4e2bc22: ('cmovne','rdx, rax'),
 0x4e2bc26: ('mov','r13, qword ptr [rdx]'),
 0x4e2bc29: ('jne','0x4e2bc91'),
 0x4e2bc5d: ('mov','rax, qword ptr [r14 + 0x20]'),
 0x4e2bc91: ('lea','rdx, [r14 + 0x18]'),
 0x4e2bc95: ('lea','rax, [r14 + 0xa8]'),
 0x4e2bc9c: ('mov','rsi, qword ptr [r14 + 0xa8]'),
 0x4e2bca3: ('cmp','rsi, rbp'),
 0x4e2bca6: ('cmovne','rcx, rsi'),
 0x4e2bcaa: ('cmove','rax, rdx'),
 0x4e2bdd7: ('lea','rdi, [rsp + 0x80]'),
 0x4e2bddf: ('lea','rsi, [rsp + 8]'),
 0x4e2be0b: ('jmp','0x4e2c00f'),
 0x4e2be72: ('lea','rdi, [rsp + 0x80]'),
 0x4e2be7a: ('lea','rsi, [rsp + 8]'),
 0x4e2bea6: ('mov','rax, qword ptr [r14 + 0x80]'),
 0x4e2bf23: ('imul','rdi, rcx, 0x68'),
 0x4e2bf84: ('lea','rdi, [rsp + 0x140]'),
 0x4e2bf8c: ('lea','rsi, [rsp + 8]'),
 0x4e2bf96: ('lea','rdi, [rsp + 8]'),
 0x4e2bf9b: ('lea','rsi, [rsp + 0x140]'),
 0x4e2c00f: ('inc','r13'),
 0x4e2c012: ('mov','rax, 0xffffffffffffffff'),
 0x4e2c019: ('cmovne','rax, r13'),
 0x4e2c039: ('mov','qword ptr [rbx + 0xb0], rax'),
 0x4e2c0ba: ('mov','qword ptr [rbx + 0x60], rbp'),
 0x4e2c12a: ('mov','rax, qword ptr [rsp + 0x80]'),
 0x4e2c137: ('mov','rdi, qword ptr [rsp + 0x88]'),
 0x4e2c13f: ('shl','rax, 2'),
 0x4e2c143: ('lea','rsi, [rax + rax*4]'),
}


HELPER_ANCHORS = {
 0x5ba6998: ('lea','rdx, [rax + 0x68]'),
 0x5ba699f: ('lea','rdx, [rax + 0x18]'),
 0x5ba69d2: ('mov','rbp, qword ptr [rdx]'),
 0x5ba69d5: ('mov','ecx, dword ptr [rax + 0x10]'),
 0x5ba69dc: ('movups','xmm0, xmmword ptr [rax]'),
 0x5ba6a91: ('mov','qword ptr [rax + 0x18], rbp'),
 0x5ba6ade: ('mov','ecx, 8'),
 0x5ba6ae3: ('mov','r8d, 0x20'),
 0x5ba6b20: ('mov','qword ptr [rax + rcx + 0x18], r13'),
 0x5ba6d17: ('add','rcx, 0x378'),
 0x5ba6d1e: ('shl','r10, 4'),
 0x5ba6d30: ('mov','r13, qword ptr [r10]'),
 0x4dbfffe: ('cmp','rdx, 0x40'),
 0x4dc0002: ('jbe','0x4dc003c'),
 0x4dc002d: ('movabs','rax, 0x8000000000000000'),
 0x4dc007b: ('cmp','rsi, 0x15'),
}

def inspect(im, body):
 need(len(body) == END-START, 'full owner extent')
 ins = list(im.md.disasm(body, START)); by = {i.address:i for i in ins}
 need(sum(i.size for i in ins) == len(body), 'complete owner decode')
 calls = {}
 for i in ins:
  if i.mnemonic == 'call':
   if i.operands[0].type == X86_OP_IMM: dest=i.operands[0].imm
   else: dest=i.address+i.size+i.operands[0].mem.disp
   calls[i.address]=dest
 need(calls == EXPECTED, 'exact helper bindings')
 for a,want in ANCHORS.items():
  need((by[a].mnemonic,by[a].op_str)==want, f'anchor {a:#x}')
 # Enumerate structural paths. All ordinary branches are forward, and calls
 # are opaque returning edges. No register evaluation or target execution.
 def visit(pc, history, active):
  need(pc not in active, 'acyclic normal CFG')
  need(pc in by, 'instruction-boundary edge')
  i=by[pc]; active=active|{pc}
  if i.mnemonic=='ret': return [(history, active)]
  if i.mnemonic=='call':
   need(i.operands[0].type==X86_OP_IMM, 'normal call is direct')
   return visit(pc+i.size, history+(calls[pc],), active)
  if i.group(capstone.CS_GRP_JUMP):
   need(i.operands[0].type==X86_OP_IMM, 'direct branch')
   out=visit(i.operands[0].imm, history, active)
   if i.mnemonic!='jmp':out+=visit(pc+i.size, history, active)
   return out
  return visit(pc+i.size, history, active)
 paths=visit(START,(),set())
 expected={(0x57e8d40,QC),(0x57e8d40,QC,0x5ba6950,0x4dbffc0)}
 need({p[0] for p in paths}==expected,'normal path helper sequences')
 need(all(p[0].count(QC)==1 for p in paths),'exactly one QC projection')
 reachable=set().union(*(p[1] for p in paths))
 need(0x4e2c127 not in reachable,'cleanup separate from normal entry')
 counts={','.join(hex(a) for a in seq):sum(p[0]==seq for p in paths) for seq in sorted(expected)}
 return ins, counts, sorted(reachable)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');args=ap.parse_args()
 im=prior.Image();need(im.ends[START]==END,'FDE extent')
 body=im.body(START);ins,counts,reachable=inspect(im,body)
 helper_ins = [i for a in (0x5ba6950,0x4dbffc0) for i in im.md.disasm(im.body(a),a)]
 by = {i.address:i for i in helper_ins}
 for a,want in HELPER_ANCHORS.items():
  need((by[a].mnemonic,by[a].op_str)==want,f'helper anchor {a:#x}')
 incoming,rejected,pointers=prior.incoming(im,{START,0x5ba6950,0x4dbffc0})
 need(not rejected,'validated xref boundaries')
 slot=0x64eb2f0
 need(im.rels[slot]==[(8,0,START)],'summary entry RELATIVE slot')
 need(im.data[im.offset(slot,8):im.offset(slot,8)+8]==bytes(8),'unrelocated slot bytes')
 # Full .text FF /2 RIP-relative six-byte CALL scan; verify every hit by
 # decoding the complete containing FDE, not merely finding byte patterns.
 import bisect
 starts=sorted(im.ends);sec=next(s for s in im.sections if s['name']=='.text')
 text=im.data[sec['offset']:sec['offset']+sec['size']]
 slot_calls=[];pos=text.find(b'\xff\x15')
 while pos>=0 and pos+6<=len(text):
  site=sec['address']+pos
  if site+6+struct.unpack_from('<i',text,pos+2)[0]==slot:
   owner=starts[bisect.bisect_right(starts,site)-1]
   need(site<im.ends[owner],'slot caller FDE')
   decoded=list(im.md.disasm(im.body(owner),owner))
   need(sum(i.size for i in decoded)==len(im.body(owner)),'slot owner full decode')
   hit=[i for i in decoded if i.address==site and i.mnemonic=='call' and i.size==6]
   need(len(hit)==1,'slot call boundary')
   slot_calls.append([owner,im.ends[owner],site,slot,prior.digest(im.body(owner))])
  pos=text.find(b'\xff\x15',pos+1)
 need([x[2] for x in slot_calls]==[0x57e8246,0x57e8325,0x57e8887],'three indirect callers')
 # Mutations below target digest validation: one wrong helper, one skipped
 # projection, a selector displacement, and one truncated extent.
 mutations=[]
 for label,at,data in [
  ('wrong_projector',0x4e2bde5,struct.pack('<i',0x5b7b900-(0x4e2bde4+5))),
  ('bypass_projection',0x4e2bc64+2,struct.pack('<i',0x4e2c00f-(0x4e2bc64+6))),
  ('wrong_selector',0x4e2bbfa+3,b'\x20')]:
  damaged=bytearray(body);off=at-START;damaged[off:off+len(data)]=data
  try:inspect(im,bytes(damaged))
  except ValueError as e:mutations.append([label,str(e)])
  else:raise ValueError('mutation accepted: '+label)
 try:inspect(im,body[:-1])
 except ValueError as e:mutations.append(['truncated_extent',str(e)])
 else:raise ValueError('truncation accepted')
 fdes=[f for f in im.fdes if f['start'] in {START,0x5ba6950,0x4dbffc0}]
 result=dict(target_sha256=prior.SHA,owner=im.describe(START),fdes=fdes,
  helper_bodies=[im.describe(a) for a in [0x5ba6950,0x4dbffc0]],
  normal_path_counts=counts,normal_reachable_instructions=len(reachable),
  incoming=incoming,rejected=rejected,relative_entry_pointers=pointers,slot_calls=slot_calls,
  controls=mutations,capstone=capstone.__version__,parser_sha256=prior.digest(p.read_bytes()))
 raw='address\tbytes\tinstruction\n'+'\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}' for i in ins+helper_ins if i.address in ANCHORS or i.address in EXPECTED or i.address in HELPER_ANCHORS)+'\n'
 for name,data in [('observations.json',json.dumps(result,indent=2)+'\n'),('raw.tsv',raw)]:
  dest=HERE/name
  if args.record:dest.write_text(data, encoding="utf-8")
  need(dest.read_text(encoding="utf-8")==data,'snapshot '+name)
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='qc-summary-') as td:
  exe=Path(td)/'selector-tests'
  subprocess.run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=2',str(HERE/'selector.rs'),'-o',str(exe)],check=True)
  subprocess.run([str(exe)],check=True)
 print(json.dumps({'normal_paths':counts,'controls':mutations,'incoming':len(incoming)},indent=2))
 print('PASS static QC summary owner; no full-body Rust identity claim')
if __name__=='__main__':main()
