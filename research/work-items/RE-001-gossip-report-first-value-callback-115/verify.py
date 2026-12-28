#!/usr/bin/env python3
"""RE-001: map node115 gossip report first-value callback and separator gating"""
import argparse,json,struct
from pathlib import Path
import collect as c

def binding_check(im):
 sec=next(s for s in im.ss if s['name']=='.rela.dyn')
 c.require(sec['size']%24==0,'bad rela size')
 seen={}
 for o in range(sec['offset'],sec['offset']+sec['size'],24):
  a,i,t=struct.unpack_from('<QQq',im.b,o)
  if a in c.BINDINGS:
   c.require(a not in seen,'duplicate binding');seen[a]=(i,t)
 for a,t in c.BINDINGS.items():c.require(seen.get(a)==(8,t),'changed binding: '+hex(a))

EXPECTED_F_57A6F10_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '00000000057a6f10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5a1520>:', ' 57a6f10:\t41 56                                           \tpush   r14', ' 57a6f12:\t53                                              \tpush   rbx', ' 57a6f13:\t50                                              \tpush   rax', ' 57a6f14:\t48 89 f3                                        \tmov    rbx,rsi', ' 57a6f17:\t48 8b 07                                        \tmov    rax,QWORD PTR [rdi]', ' 57a6f1a:\t48 8b 00                                        \tmov    rax,QWORD PTR [rax]', ' 57a6f1d:\t4c 8b 30                                        \tmov    r14,QWORD PTR [rax]', ' 57a6f20:\t4c 89 f7                                        \tmov    rdi,r14', ' 57a6f23:\tff 15 2f a2 d3 00                               \tcall   QWORD PTR [rip+0xd3a22f]        # 64e1158 <__register_atfork@plt+0xef5c8>', ' 57a6f29:\t84 c0                                           \ttest   al,al', ' 57a6f2b:\t75 13                                           \tjne    57a6f40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5a14f0>', ' 57a6f2d:\t48 8b 3b                                        \tmov    rdi,QWORD PTR [rbx]', ' 57a6f30:\t48 8b 43 08                                     \tmov    rax,QWORD PTR [rbx+0x8]', ' 57a6f34:\tbe 54 00 00 00                                  \tmov    esi,0x54', ' 57a6f39:\tff 50 20                                        \tcall   QWORD PTR [rax+0x20]', ' 57a6f3c:\t84 c0                                           \ttest   al,al', ' 57a6f3e:\t74 0a                                           \tje     57a6f4a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5a14e6>', ' 57a6f40:\tb0 01                                           \tmov    al,0x1', ' 57a6f42:\t48 83 c4 08                                     \tadd    rsp,0x8', ' 57a6f46:\t5b                                              \tpop    rbx', ' 57a6f47:\t41 5e                                           \tpop    r14', ' 57a6f49:\tc3                                              \tret', ' 57a6f4a:\t49 83 c6 04                                     \tadd    r14,0x4', ' 57a6f4e:\t4c 89 f7                                        \tmov    rdi,r14', ' 57a6f51:\t48 89 de                                        \tmov    rsi,rbx', ' 57a6f54:\t48 83 c4 08                                     \tadd    rsp,0x8', ' 57a6f58:\t5b                                              \tpop    rbx', ' 57a6f59:\t41 5e                                           \tpop    r14', ' 57a6f5b:\tff 25 ff a1 d3 00                               \tjmp    QWORD PTR [rip+0xd3a1ff]        # 64e1160 <__register_atfork@plt+0xef5d0>']

def f_57a6f10_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_57A6F10_GNU_TXT_EXACT else '57a6f10.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_57a6f10_gnu_txt_exact_mismatch(open(_exact_dir / '57a6f10.gnu.txt').read().splitlines()):
     raise AssertionError('57a6f10.gnu.txt exact mismatch')
 raw=c.TARGET.read_bytes();im=c.Image(raw);record,exports=c.collect(raw,True)
 for name,text in exports.items():c.require(text==(c.PACKET/name).read_text(),'native export differs '+name)
 c.require(record==json.loads((c.PACKET/'records.json').read_text()),'retained record differs')
 scope=c.obligations(im);rejected=[]
 for pin in scope['pins']+scope['data_pins']:
  a=int(pin['va'],16);n=len(bytes.fromhex(pin['bytes']));b=bytearray(raw);b[im.offset(a,n)+n-1]^=1
  try:c.obligations(c.Image(b),only=pin['name'])
  except ValueError as e:c.require(str(e)=='changed obligation: '+pin['name'],'wrong narrow rejection');rejected.append(pin['name'])
  else:raise ValueError('missed instruction/data corruption')
 binding_check(im);binding_rejected=[]
 for r in record['relocation_writers']:
  a=int(r['slot'],16)
  if a not in c.BINDINGS:continue
  b=bytearray(raw);b[int(r['rela_file_offset'],16)+16]^=1
  try:binding_check(c.Image(b))
  except ValueError as e:c.require(str(e)=='changed binding: '+hex(a),'wrong binding rejection');binding_rejected.append(hex(a))
  else:raise ValueError('missed relocation corruption')
 import_rejected=[]
 for r in record['imports']:
  b=bytearray(raw);b[int(r['rela_file_offset'],16)+8]^=1
  try:c.imports(c.Image(b))
  except ValueError:import_rejected.append(r['name'])
  else:raise ValueError('missed imported writer mutation')
 for b in [raw[:-1],bytes([raw[0]^1])+raw[1:]]:
  try:c.collect(b)
  except ValueError as e:c.require(str(e)=='wrong capture','wrong identity rejection')
  else:raise ValueError('missed identity control')
 return {'target_sha256':c.SHA,'retained_records_equal':True,'instruction_corruptions_rejected':rejected,'relocation_addend_corruptions_rejected':binding_rejected,'import_writer_mutations_rejected':import_rejected,'identity_controls_rejected':2,'full_fdes':len(record['owners']),'exported_bytes':sum(o['length'] for o in record['owners']),'exported_instructions':sum(o['instructions'] for o in record['owners']),'captured_code_executed_or_emulated':False}
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--out',type=Path,required=True);o=a.parse_args().out;c.require(not o.exists(),'output must be fresh');r=verify();o.write_text(c.dump(r));print(c.dump(r))
