#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Focused static evidence extraction. Run only to regenerate this packet's records."""
from pathlib import Path
import json, struct, hashlib, subprocess
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
    raw=f.read(); f.seek(0); e=ELFFile(f)
    sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
    def at(a,n):
        for b,d in sections:
            if b<=a and a+n<=b+len(d): return d[a-b:a-b+n]
        raise ValueError(hex(a))
    h=e.get_section_by_name('.eh_frame_hdr'); hd=h.data(); fdes={}
    for i in range(struct.unpack_from('<I',hd,8)[0]):
        a,v=struct.unpack_from('<ii',hd,12+8*i); a+=h['sh_addr'];v+=h['sh_addr']
        if a in (0x2f162c0,0x2ec66b0,0x2f16fa0,0x2ec9fe0,0x2f16720,0x2ef4da0,0x2f00c30,0x2ee1ee0,0x2ecabd0,0x2ef3770):
            r=at(v,16)
            if not (v+8+struct.unpack_from('<i',r,8)[0]==a):
                raise AssertionError()
            fdes[hex(a)]={'header_va':hex(h['sh_addr']+12+8*i),'header_hex':hd[12+8*i:20+8*i].hex(),'fde_va':hex(v),'fde_prefix_hex':r.hex(),'size':struct.unpack_from('<I',r,12)[0]}
    ranges=[('function',0x2f162c0,468),('keys',0x644474,13),('field_question',0x459478,8),('response_jump_slot_48',0x642598+48*4,4),('response_branch',0x2f00e91,35),('query_dispatch',0x2975ca3,250),('query_response_tag',0x2975d97,6),('field_owner',0x2f16fd7,25)]
    for parent,site,target in [(0x2ec66b0,0x2ec676a,0x2f162c0),(0x2f16fa0,0x2f16feb,0x2ec66b0),(0x2ec9fe0,0x2eca0bd,0x2f16fa0),(0x2f16720,0x2f167ee,0x2ec9fe0),(0x2ef4da0,0x2ef4fbf,0x2f16720),(0x2f00c30,0x2f00eaf,0x2ef4da0)]: ranges.append((f'edge_{parent:x}_{target:x}',site,5))
    relsec=e.get_section_by_name('.rela.dyn')
    for i,r in enumerate(relsec.iter_relocations()):
        if r['r_offset']==0x643ace0:
            if not (r['r_info_type']==8):
                raise AssertionError()
            ranges.extend([('request_name_record',0x643ace0,16),('request_name_relocation',relsec['sh_addr']+24*i,24),('request_name',r['r_addend'],14),('request_jump_slot_48',0x600060+48*4,4)])
            break
    else: raise AssertionError('request name relocation missing')
    records=[]
    for name,a,n in ranges:
        data=at(a,n);records.append(dict(name=name,va=hex(a),size=n,hex=data.hex(),sha256=hashlib.sha256(data).hexdigest()))
    result=dict(target_sha256=hashlib.sha256(raw).hexdigest(),base_commit='28db14324bba70fec04fd2692ad2adbec7958044',query_record=[{'arm':48,'name':'settledOutcome','states':[49],'boxed':False}],fdes=fdes,ranges=records)
    P.joinpath('evidence.json').write_text(json.dumps(result,indent=2)+'\n')
    P.joinpath('target.asm').write_text(subprocess.check_output(['objdump','-d','--start-address=0x2f162c0','--stop-address=0x2f16494','artifacts/node/115/hl-node'],cwd=ROOT,text=True))
