#!/usr/bin/env python3
"""RE-001: resolve node115 split byte-search fallback and result offsets"""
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

EXPECTED_F_16818B0_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '00000000016818b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b80>:', ' 16818b0:\t41 56                                           \tpush   r14', ' 16818b2:\t53                                              \tpush   rbx', ' 16818b3:\t48 89 d1                                        \tmov    rcx,rdx', ' 16818b6:\t48 8d 56 07                                     \tlea    rdx,[rsi+0x7]', ' 16818ba:\t48 83 e2 f8                                     \tand    rdx,0xfffffffffffffff8', ' 16818be:\t48 29 f2                                        \tsub    rdx,rsi', ' 16818c1:\t75 08                                           \tjne    16818cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b65>', ' 16818c3:\t48 8d 41 f0                                     \tlea    rax,[rcx-0x10]', ' 16818c7:\t31 d2                                           \txor    edx,edx', ' 16818c9:\teb 30                                           \tjmp    16818fb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b35>', ' 16818cb:\t48 39 d1                                        \tcmp    rcx,rdx', ' 16818ce:\t48 0f 42 d1                                     \tcmovb  rdx,rcx', ' 16818d2:\t48 85 c9                                        \ttest   rcx,rcx', ' 16818d5:\t74 1b                                           \tje     16818f2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b3e>', ' 16818d7:\t45 31 c0                                        \txor    r8d,r8d', ' 16818da:\t66 0f 1f 44 00 00                               \tnop    WORD PTR [rax+rax*1+0x0]', ' 16818e0:\t42 38 3c 06                                     \tcmp    BYTE PTR [rsi+r8*1],dil', ' 16818e4:\t0f 84 91 00 00 00                               \tje     168197b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6ab5>', ' 16818ea:\t49 ff c0                                        \tinc    r8', ' 16818ed:\t4c 39 c2                                        \tcmp    rdx,r8', ' 16818f0:\t75 ee                                           \tjne    16818e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b50>', ' 16818f2:\t48 8d 41 f0                                     \tlea    rax,[rcx-0x10]', ' 16818f6:\t48 39 c2                                        \tcmp    rdx,rax', ' 16818f9:\t77 5a                                           \tja     1681955 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6adb>', ' 16818fb:\t49 b8 80 80 80 80 80 80 80 80                   \tmovabs r8,0x8080808080808080', ' 1681905:\t49 b9 00 01 01 01 01 01 01 01                   \tmovabs r9,0x101010101010100', ' 168190f:\t44 0f b6 df                                     \tmovzx  r11d,dil', ' 1681913:\t4d 8d 51 01                                     \tlea    r10,[r9+0x1]', ' 1681917:\t4d 0f af d3                                     \timul   r10,r11', ' 168191b:\t0f 1f 44 00 00                                  \tnop    DWORD PTR [rax+rax*1+0x0]', ' 1681920:\t4c 8b 1c 16                                     \tmov    r11,QWORD PTR [rsi+rdx*1]', ' 1681924:\t4d 31 d3                                        \txor    r11,r10', ' 1681927:\t4c 89 cb                                        \tmov    rbx,r9', ' 168192a:\t4c 29 db                                        \tsub    rbx,r11', ' 168192d:\t4c 09 db                                        \tor     rbx,r11', ' 1681930:\t4c 8b 5c 16 08                                  \tmov    r11,QWORD PTR [rsi+rdx*1+0x8]', ' 1681935:\t4d 31 d3                                        \txor    r11,r10', ' 1681938:\t4d 89 ce                                        \tmov    r14,r9', ' 168193b:\t4d 29 de                                        \tsub    r14,r11', ' 168193e:\t4d 09 de                                        \tor     r14,r11', ' 1681941:\t4c 21 c3                                        \tand    rbx,r8', ' 1681944:\t4c 21 f3                                        \tand    rbx,r14', ' 1681947:\t4c 39 c3                                        \tcmp    rbx,r8', ' 168194a:\t75 09                                           \tjne    1681955 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6adb>', ' 168194c:\t48 83 c2 10                                     \tadd    rdx,0x10', ' 1681950:\t48 39 c2                                        \tcmp    rdx,rax', ' 1681953:\t76 cb                                           \tjbe    1681920 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6b10>', ' 1681955:\t31 c0                                           \txor    eax,eax', ' 1681957:\t48 39 d1                                        \tcmp    rcx,rdx', ' 168195a:\t74 12                                           \tje     168196e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6ac2>', ' 168195c:\t0f 1f 40 00                                     \tnop    DWORD PTR [rax+0x0]', ' 1681960:\t40 38 3c 16                                     \tcmp    BYTE PTR [rsi+rdx*1],dil', ' 1681964:\t74 0c                                           \tje     1681972 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6abe>', ' 1681966:\t48 ff c2                                        \tinc    rdx', ' 1681969:\t48 39 d1                                        \tcmp    rcx,rdx', ' 168196c:\t75 f2                                           \tjne    1681960 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46c6ad0>', ' 168196e:\t5b                                              \tpop    rbx', ' 168196f:\t41 5e                                           \tpop    r14', ' 1681971:\tc3                                              \tret', ' 1681972:\tb8 01 00 00 00                                  \tmov    eax,0x1', ' 1681977:\t5b                                              \tpop    rbx', ' 1681978:\t41 5e                                           \tpop    r14', ' 168197a:\tc3                                              \tret', ' 168197b:\tb8 01 00 00 00                                  \tmov    eax,0x1', ' 1681980:\t4c 89 c2                                        \tmov    rdx,r8', ' 1681983:\t5b                                              \tpop    rbx', ' 1681984:\t41 5e                                           \tpop    r14', ' 1681986:\tc3                                              \tret']

def f_16818b0_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_16818B0_GNU_TXT_EXACT else '16818b0.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_16818b0_gnu_txt_exact_mismatch(open(_exact_dir / '16818b0.gnu.txt').read().splitlines()):
     raise AssertionError('16818b0.gnu.txt exact mismatch')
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
