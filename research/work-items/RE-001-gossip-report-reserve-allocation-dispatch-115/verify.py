#!/usr/bin/env python3
"""RE-001: map node115 reserve layout overflow and allocator dispatch"""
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

EXPECTED_F_5963650_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000005963650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4de0>:', ' 5963650:\t41 57                                           \tpush   r15', ' 5963652:\t41 56                                           \tpush   r14', ' 5963654:\t41 54                                           \tpush   r12', ' 5963656:\t53                                              \tpush   rbx', ' 5963657:\t50                                              \tpush   rax', ' 5963658:\t4c 89 c8                                        \tmov    rax,r9', ' 596365b:\t4d 89 c7                                        \tmov    r15,r8', ' 596365e:\t49 89 d0                                        \tmov    r8,rdx', ' 5963661:\t48 89 fb                                        \tmov    rbx,rdi', ' 5963664:\t48 f7 e1                                        \tmul    rcx', ' 5963667:\t49 89 c6                                        \tmov    r14,rax', ' 596366a:\t0f 90 c0                                        \tseto   al', ' 596366d:\t48 b9 00 00 00 00 00 00 00 80                   \tmovabs rcx,0x8000000000000000', ' 5963677:\t4c 29 f9                                        \tsub    rcx,r15', ' 596367a:\t49 39 ce                                        \tcmp    r14,rcx', ' 596367d:\t0f 97 c1                                        \tseta   cl', ' 5963680:\t08 c1                                           \tor     cl,al', ' 5963682:\t41 bc 01 00 00 00                               \tmov    r12d,0x1', ' 5963688:\t74 0d                                           \tje     5963697 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d99>', ' 596368a:\tb8 08 00 00 00                                  \tmov    eax,0x8', ' 596368f:\t45 31 f6                                        \txor    r14d,r14d', ' 5963692:\te9 8f 00 00 00                                  \tjmp    5963726 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d0a>', ' 5963697:\t48 85 f6                                        \ttest   rsi,rsi', ' 596369a:\t74 37                                           \tje     59636d3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d5d>', ' 596369c:\t49 83 ff 11                                     \tcmp    r15,0x11', ' 59636a0:\t0f 92 c0                                        \tsetb   al', ' 59636a3:\t4d 39 f7                                        \tcmp    r15,r14', ' 59636a6:\t0f 96 c1                                        \tsetbe  cl', ' 59636a9:\t84 c8                                           \ttest   al,cl', ' 59636ab:\t75 18                                           \tjne    59636c5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d6b>', ' 59636ad:\tf3 49 0f bc d7                                  \ttzcnt  rdx,r15', ' 59636b2:\t48 85 d2                                        \ttest   rdx,rdx', ' 59636b5:\t74 0e                                           \tje     59636c5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d6b>', ' 59636b7:\t4c 89 c7                                        \tmov    rdi,r8', ' 59636ba:\t4c 89 f6                                        \tmov    rsi,r14', ' 59636bd:\tff 15 bd be b7 00                               \tcall   QWORD PTR [rip+0xb7bebd]        # 64df580 <__register_atfork@plt+0xed9f0>', ' 59636c3:\teb 42                                           \tjmp    5963707 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d29>', ' 59636c5:\t4c 89 c7                                        \tmov    rdi,r8', ' 59636c8:\t4c 89 f6                                        \tmov    rsi,r14', ' 59636cb:\tff 15 b7 be b7 00                               \tcall   QWORD PTR [rip+0xb7beb7]        # 64df588 <__register_atfork@plt+0xed9f8>', ' 59636d1:\teb 34                                           \tjmp    5963707 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d29>', ' 59636d3:\t4d 85 f6                                        \ttest   r14,r14', ' 59636d6:\t74 3f                                           \tje     5963717 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d19>', ' 59636d8:\t49 83 ff 11                                     \tcmp    r15,0x11', ' 59636dc:\t0f 92 c0                                        \tsetb   al', ' 59636df:\t4d 39 f7                                        \tcmp    r15,r14', ' 59636e2:\t0f 96 c1                                        \tsetbe  cl', ' 59636e5:\t84 c8                                           \ttest   al,cl', ' 59636e7:\t75 15                                           \tjne    59636fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d32>', ' 59636e9:\tf3 49 0f bc f7                                  \ttzcnt  rsi,r15', ' 59636ee:\t48 85 f6                                        \ttest   rsi,rsi', ' 59636f1:\t74 0b                                           \tje     59636fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d32>', ' 59636f3:\t4c 89 f7                                        \tmov    rdi,r14', ' 59636f6:\tff 15 94 be b7 00                               \tcall   QWORD PTR [rip+0xb7be94]        # 64df590 <__register_atfork@plt+0xeda00>', ' 59636fc:\teb 09                                           \tjmp    5963707 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d29>', ' 59636fe:\t4c 89 f7                                        \tmov    rdi,r14', ' 5963701:\tff 15 79 bd b7 00                               \tcall   QWORD PTR [rip+0xb7bd79]        # 64df480 <__register_atfork@plt+0xed8f0>', ' 5963707:\t48 85 c0                                        \ttest   rax,rax', ' 596370a:\t75 0e                                           \tjne    596371a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d16>', ' 596370c:\t4c 89 7b 08                                     \tmov    QWORD PTR [rbx+0x8],r15', ' 5963710:\tb8 10 00 00 00                                  \tmov    eax,0x10', ' 5963715:\teb 0f                                           \tjmp    5963726 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4d0a>', ' 5963717:\t4c 89 f8                                        \tmov    rax,r15', ' 596371a:\t48 89 43 08                                     \tmov    QWORD PTR [rbx+0x8],rax', ' 596371e:\tb8 10 00 00 00                                  \tmov    eax,0x10', ' 5963723:\t45 31 e4                                        \txor    r12d,r12d', ' 5963726:\t4c 89 34 03                                     \tmov    QWORD PTR [rbx+rax*1],r14', ' 596372a:\t4c 89 23                                        \tmov    QWORD PTR [rbx],r12', ' 596372d:\t48 83 c4 08                                     \tadd    rsp,0x8', ' 5963731:\t5b                                              \tpop    rbx', ' 5963732:\t41 5c                                           \tpop    r12', ' 5963734:\t41 5e                                           \tpop    r14', ' 5963736:\t41 5f                                           \tpop    r15', ' 5963738:\tc3                                              \tret']

def f_5963650_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_5963650_GNU_TXT_EXACT else '5963650.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_5963650_gnu_txt_exact_mismatch(open(_exact_dir / '5963650.gnu.txt').read().splitlines()):
     raise AssertionError('5963650.gnu.txt exact mismatch')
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
