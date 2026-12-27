#!/usr/bin/env python3
"""RE-001: map node115 child read probe before buffer growth"""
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

EXPECTED_F_5C7FB80_GNU_TXT_EXACT = ['', '<authenticated-node115>:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000005c7fb80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc88b0>:', ' 5c7fb80:\t55                                              \tpush   rbp', ' 5c7fb81:\t48 89 e5                                        \tmov    rbp,rsp', ' 5c7fb84:\t41 57                                           \tpush   r15', ' 5c7fb86:\t41 56                                           \tpush   r14', ' 5c7fb88:\t41 55                                           \tpush   r13', ' 5c7fb8a:\t41 54                                           \tpush   r12', ' 5c7fb8c:\t53                                              \tpush   rbx', ' 5c7fb8d:\t48 83 ec 38                                     \tsub    rsp,0x38', ' 5c7fb91:\t48 89 f3                                        \tmov    rbx,rsi', ' 5c7fb94:\t41 89 fe                                        \tmov    r14d,edi', ' 5c7fb97:\t0f 57 c0                                        \txorps  xmm0,xmm0', ' 5c7fb9a:\t0f 29 45 b0                                     \tmovaps XMMWORD PTR [rbp-0x50],xmm0', ' 5c7fb9e:\t0f 29 45 a0                                     \tmovaps XMMWORD PTR [rbp-0x60],xmm0', ' 5c7fba2:\t48 8d 75 a0                                     \tlea    rsi,[rbp-0x60]', ' 5c7fba6:\tba 20 00 00 00                                  \tmov    edx,0x20', ' 5c7fbab:\tff 15 5f 27 86 00                               \tcall   QWORD PTR [rip+0x86275f]        # 64e2310 <__register_atfork@plt+0xf0780>', ' 5c7fbb1:\t48 83 f8 ff                                     \tcmp    rax,0xffffffffffffffff', ' 5c7fbb5:\t74 57                                           \tje     5c7fc0e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8822>', ' 5c7fbb7:\t48 83 f8 21                                     \tcmp    rax,0x21', ' 5c7fbbb:\t0f 83 b7 00 00 00                               \tjae    5c7fc78 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc87b8>', ' 5c7fbc1:\t48 8b 0b                                        \tmov    rcx,QWORD PTR [rbx]', ' 5c7fbc4:\t4c 8b 7b 10                                     \tmov    r15,QWORD PTR [rbx+0x10]', ' 5c7fbc8:\t4c 29 f9                                        \tsub    rcx,r15', ' 5c7fbcb:\t48 39 c8                                        \tcmp    rax,rcx', ' 5c7fbce:\t49 89 c6                                        \tmov    r14,rax', ' 5c7fbd1:\t0f 87 c5 00 00 00                               \tja     5c7fc9c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8794>', ' 5c7fbd7:\t48 85 c0                                        \ttest   rax,rax', ' 5c7fbda:\t74 17                                           \tje     5c7fbf3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc883d>', ' 5c7fbdc:\t48 8b 7b 08                                     \tmov    rdi,QWORD PTR [rbx+0x8]', ' 5c7fbe0:\t4c 01 ff                                        \tadd    rdi,r15', ' 5c7fbe3:\t48 8d 75 a0                                     \tlea    rsi,[rbp-0x60]', ' 5c7fbe7:\t48 89 c2                                        \tmov    rdx,rax', ' 5c7fbea:\tff 15 18 f9 85 00                               \tcall   QWORD PTR [rip+0x85f918]        # 64df508 <__register_atfork@plt+0xed978>', ' 5c7fbf0:\t4c 89 f0                                        \tmov    rax,r14', ' 5c7fbf3:\t49 01 c7                                        \tadd    r15,rax', ' 5c7fbf6:\t4c 89 7b 10                                     \tmov    QWORD PTR [rbx+0x10],r15', ' 5c7fbfa:\t31 c0                                           \txor    eax,eax', ' 5c7fbfc:\t4c 89 f2                                        \tmov    rdx,r14', ' 5c7fbff:\t48 83 c4 38                                     \tadd    rsp,0x38', ' 5c7fc03:\t5b                                              \tpop    rbx', ' 5c7fc04:\t41 5c                                           \tpop    r12', ' 5c7fc06:\t41 5d                                           \tpop    r13', ' 5c7fc08:\t41 5e                                           \tpop    r14', ' 5c7fc0a:\t41 5f                                           \tpop    r15', ' 5c7fc0c:\t5d                                              \tpop    rbp', ' 5c7fc0d:\tc3                                              \tret', ' 5c7fc0e:\t48 89 5d d0                                     \tmov    QWORD PTR [rbp-0x30],rbx', ' 5c7fc12:\t4c 8d 7d c8                                     \tlea    r15,[rbp-0x38]', ' 5c7fc16:\tff 15 ac 03 86 00                               \tcall   QWORD PTR [rip+0x8603ac]        # 64dffc8 <__register_atfork@plt+0xee438>', ' 5c7fc1c:\t49 89 c4                                        \tmov    r12,rax', ' 5c7fc1f:\t4c 8d 6d a0                                     \tlea    r13,[rbp-0x60]', ' 5c7fc23:\t48 8b 1d e6 26 86 00                            \tmov    rbx,QWORD PTR [rip+0x8626e6]        # 64e2310 <__register_atfork@plt+0xf0780>', ' 5c7fc2a:\t66 0f 1f 44 00 00                               \tnop    WORD PTR [rax+rax*1+0x0]', ' 5c7fc30:\t41 8b 04 24                                     \tmov    eax,DWORD PTR [r12]', ' 5c7fc34:\t89 c1                                           \tmov    ecx,eax', ' 5c7fc36:\t48 c1 e0 20                                     \tshl    rax,0x20', ' 5c7fc3a:\t48 83 c8 02                                     \tor     rax,0x2', ' 5c7fc3e:\t48 c7 45 c0 01 00 00 00                         \tmov    QWORD PTR [rbp-0x40],0x1', ' 5c7fc46:\t48 89 45 c8                                     \tmov    QWORD PTR [rbp-0x38],rax', ' 5c7fc4a:\t83 f9 04                                        \tcmp    ecx,0x4', ' 5c7fc4d:\t75 40                                           \tjne    5c7fc8f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc87a1>', ' 5c7fc4f:\t4c 89 ff                                        \tmov    rdi,r15', ' 5c7fc52:\te8 39 4f ff ff                                  \tcall   5c74b90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xd38a0>', ' 5c7fc57:\tba 20 00 00 00                                  \tmov    edx,0x20', ' 5c7fc5c:\t44 89 f7                                        \tmov    edi,r14d', ' 5c7fc5f:\t4c 89 ee                                        \tmov    rsi,r13', ' 5c7fc62:\tff d3                                           \tcall   rbx', ' 5c7fc64:\t48 83 f8 ff                                     \tcmp    rax,0xffffffffffffffff', ' 5c7fc68:\t74 c6                                           \tje     5c7fc30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8800>', ' 5c7fc6a:\t48 8b 5d d0                                     \tmov    rbx,QWORD PTR [rbp-0x30]', ' 5c7fc6e:\t48 83 f8 21                                     \tcmp    rax,0x21', ' 5c7fc72:\t0f 82 49 ff ff ff                               \tjb     5c7fbc1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc886f>', ' 5c7fc78:\t48 8d 0d 99 33 84 00                            \tlea    rcx,[rip+0x843399]        # 64c3018 <__register_atfork@plt+0xd1488>', ' 5c7fc7f:\tba 20 00 00 00                                  \tmov    edx,0x20', ' 5c7fc84:\t31 ff                                           \txor    edi,edi', ' 5c7fc86:\t48 89 c6                                        \tmov    rsi,rax', ' 5c7fc89:\tff 15 e1 f8 85 00                               \tcall   QWORD PTR [rip+0x85f8e1]        # 64df570 <__register_atfork@plt+0xed9e0>', ' 5c7fc8f:\t49 89 c6                                        \tmov    r14,rax', ' 5c7fc92:\tb8 01 00 00 00                                  \tmov    eax,0x1', ' 5c7fc97:\te9 60 ff ff ff                                  \tjmp    5c7fbfc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8834>', ' 5c7fc9c:\tb9 01 00 00 00                                  \tmov    ecx,0x1', ' 5c7fca1:\t41 b8 01 00 00 00                               \tmov    r8d,0x1', ' 5c7fca7:\t48 89 df                                        \tmov    rdi,rbx', ' 5c7fcaa:\t4c 89 fe                                        \tmov    rsi,r15', ' 5c7fcad:\t48 89 c2                                        \tmov    rdx,rax', ' 5c7fcb0:\te8 9b fb ff ff                                  \tcall   5c7f850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8be0>', ' 5c7fcb5:\t4c 89 f0                                        \tmov    rax,r14', ' 5c7fcb8:\t4c 8b 7b 10                                     \tmov    r15,QWORD PTR [rbx+0x10]', ' 5c7fcbc:\te9 1b ff ff ff                                  \tjmp    5c7fbdc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xc8854>']

def f_5c7fb80_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_F_5C7FB80_GNU_TXT_EXACT else '5c7fb80.gnu.txt'


def verify():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if f_5c7fb80_gnu_txt_exact_mismatch(open(_exact_dir / '5c7fb80.gnu.txt').read().splitlines()):
     raise AssertionError('5c7fb80.gnu.txt exact mismatch')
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
