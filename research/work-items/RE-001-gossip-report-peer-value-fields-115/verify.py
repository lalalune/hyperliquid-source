#!/usr/bin/env python3
"""RE-001: map node115 gossip report peer value fields and writer status"""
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

EXPECTED_F_4FAC950_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000004fac950 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9bae0>:', ' 4fac950:\t41 57                                           \tpush   r15', ' 4fac952:\t41 56                                           \tpush   r14', ' 4fac954:\t53                                              \tpush   rbx', ' 4fac955:\t48 83 ec 30                                     \tsub    rsp,0x30', ' 4fac959:\t48 89 fb                                        \tmov    rbx,rdi', ' 4fac95c:\t4c 8b 36                                        \tmov    r14,QWORD PTR [rsi]', ' 4fac95f:\t49 8b 46 10                                     \tmov    rax,QWORD PTR [r14+0x10]', ' 4fac963:\t49 39 06                                        \tcmp    QWORD PTR [r14],rax', ' 4fac966:\t0f 84 b5 00 00 00                               \tje     4faca21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba0f>', ' 4fac96c:\t49 8b 4e 08                                     \tmov    rcx,QWORD PTR [r14+0x8]', ' 4fac970:\tc6 04 01 7b                                     \tmov    BYTE PTR [rcx+rax*1],0x7b', ' 4fac974:\t48 ff c0                                        \tinc    rax', ' 4fac977:\t49 89 46 10                                     \tmov    QWORD PTR [r14+0x10],rax', ' 4fac97b:\t66 c7 44 24 08 00 01                            \tmov    WORD PTR [rsp+0x8],0x100', ' 4fac982:\t48 89 74 24 10                                  \tmov    QWORD PTR [rsp+0x10],rsi', ' 4fac987:\t48 8d 4b 08                                     \tlea    rcx,[rbx+0x8]', ' 4fac98b:\t48 8d 35 46 cd 4a fb                            \tlea    rsi,[rip+0xfffffffffb4acd46]        # 4596d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58eed58>', ' 4fac992:\t48 8d 7c 24 08                                  \tlea    rdi,[rsp+0x8]', ' 4fac997:\tba 08 00 00 00                                  \tmov    edx,0x8', ' 4fac99c:\te8 1f d3 0c 00                                  \tcall   5079cc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xcce770>', ' 4fac9a1:\t48 85 c0                                        \ttest   rax,rax', ' 4fac9a4:\t75 71                                           \tjne    4faca17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba19>', ' 4fac9a6:\t80 7c 24 08 01                                  \tcmp    BYTE PTR [rsp+0x8],0x1', ' 4fac9ab:\t74 52                                           \tje     4fac9ff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba31>', ' 4fac9ad:\t48 8d 35 9c 53 4a fb                            \tlea    rsi,[rip+0xfffffffffb4a539c]        # 451d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f66e0>', ' 4fac9b4:\t48 8d 7c 24 08                                  \tlea    rdi,[rsp+0x8]', ' 4fac9b9:\tba 10 00 00 00                                  \tmov    edx,0x10', ' 4fac9be:\t48 89 d9                                        \tmov    rcx,rbx', ' 4fac9c1:\te8 4a a8 0c 00                                  \tcall   5077210 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xcd1220>', ' 4fac9c6:\t48 85 c0                                        \ttest   rax,rax', ' 4fac9c9:\t75 4c                                           \tjne    4faca17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba19>', ' 4fac9cb:\t31 c0                                           \txor    eax,eax', ' 4fac9cd:\tf6 44 24 08 01                                  \ttest   BYTE PTR [rsp+0x8],0x1', ' 4fac9d2:\t75 43                                           \tjne    4faca17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba19>', ' 4fac9d4:\t80 7c 24 09 00                                  \tcmp    BYTE PTR [rsp+0x9],0x0', ' 4fac9d9:\t74 3c                                           \tje     4faca17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba19>', ' 4fac9db:\t48 8b 44 24 10                                  \tmov    rax,QWORD PTR [rsp+0x10]', ' 4fac9e0:\t48 8b 18                                        \tmov    rbx,QWORD PTR [rax]', ' 4fac9e3:\t48 8b 73 10                                     \tmov    rsi,QWORD PTR [rbx+0x10]', ' 4fac9e7:\t48 39 33                                        \tcmp    QWORD PTR [rbx],rsi', ' 4fac9ea:\t74 5f                                           \tje     4faca4b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9b9e5>', ' 4fac9ec:\t48 8b 43 08                                     \tmov    rax,QWORD PTR [rbx+0x8]', ' 4fac9f0:\tc6 04 30 7d                                     \tmov    BYTE PTR [rax+rsi*1],0x7d', ' 4fac9f4:\t48 ff c6                                        \tinc    rsi', ' 4fac9f7:\t48 89 73 10                                     \tmov    QWORD PTR [rbx+0x10],rsi', ' 4fac9fb:\t31 c0                                           \txor    eax,eax', ' 4fac9fd:\teb 18                                           \tjmp    4faca17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba19>', ' 4fac9ff:\t48 c7 44 24 18 0a 00 00 00                      \tmov    QWORD PTR [rsp+0x18],0xa', ' 4faca08:\t48 8d 7c 24 18                                  \tlea    rdi,[rsp+0x18]', ' 4faca0d:\t31 f6                                           \txor    esi,esi', ' 4faca0f:\t31 d2                                           \txor    edx,edx', ' 4faca11:\tff 15 f1 40 53 01                               \tcall   QWORD PTR [rip+0x15340f1]        # 64e0b08 <__register_atfork@plt+0xeef78>', ' 4faca17:\t48 83 c4 30                                     \tadd    rsp,0x30', ' 4faca1b:\t5b                                              \tpop    rbx', ' 4faca1c:\t41 5e                                           \tpop    r14', ' 4faca1e:\t41 5f                                           \tpop    r15', ' 4faca20:\tc3                                              \tret', ' 4faca21:\tba 01 00 00 00                                  \tmov    edx,0x1', ' 4faca26:\tb9 01 00 00 00                                  \tmov    ecx,0x1', ' 4faca2b:\t41 b8 01 00 00 00                               \tmov    r8d,0x1', ' 4faca31:\t4c 89 f7                                        \tmov    rdi,r14', ' 4faca34:\t49 89 f7                                        \tmov    r15,rsi', ' 4faca37:\t48 89 c6                                        \tmov    rsi,rax', ' 4faca3a:\te8 d1 6f 9b 00                                  \tcall   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>', ' 4faca3f:\t4c 89 fe                                        \tmov    rsi,r15', ' 4faca42:\t49 8b 46 10                                     \tmov    rax,QWORD PTR [r14+0x10]', ' 4faca46:\te9 21 ff ff ff                                  \tjmp    4fac96c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9bac4>', ' 4faca4b:\tba 01 00 00 00                                  \tmov    edx,0x1', ' 4faca50:\tb9 01 00 00 00                                  \tmov    ecx,0x1', ' 4faca55:\t41 b8 01 00 00 00                               \tmov    r8d,0x1', ' 4faca5b:\t48 89 df                                        \tmov    rdi,rbx', ' 4faca5e:\te8 ad 6f 9b 00                                  \tcall   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>', ' 4faca63:\t48 8b 73 10                                     \tmov    rsi,QWORD PTR [rbx+0x10]', ' 4faca67:\teb 83                                           \tjmp    4fac9ec <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd9ba44>']

def f_4fac950_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_4FAC950_GNU_TXT_EXACT else '4fac950.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_4fac950_gnu_txt_exact_mismatch(open(_exact_dir / '4fac950.gnu.txt').read().splitlines()):
     raise AssertionError('4fac950.gnu.txt exact mismatch')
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
