#!/usr/bin/env python3
"""MIT. Fresh source build and static comparison; captured code is never executed."""
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import unwind_index
from fde_extents import eh_frame_records
PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def need(ok, message):
    if not ok: raise ValueError(message)

class Image:
    def __init__(self, data):
        self.data=data
        self.sections, header=unwind_index(data)
        _, fdes=eh_frame_records(data,self.sections)
        index={(r['start'],r['fde']) for r in header}
        self.fdes={r['start']:r['end'] for r in fdes if (r['start'],r['fde']) in index}
        self.starts=sorted(self.fdes)
        self.reloc={a:(info,add) for a,info,add in struct.iter_unpack('<QQq',self.section('.rela.dyn'))}
        self.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); self.md.detail=True
    def sec(self,name): return next(s for s in self.sections if s['name']==name)
    def section(self,name):
        s=self.sec(name);return self.data[s['offset']:s['offset']+s['size']]
    def offset(self,a,n):
        for s in self.sections:
            if s['address']<=a and a+n<=s['address']+s['size']:
                return s['offset']+a-s['address']
        raise ValueError('unmapped range')
    def read(self,a,n):
        o=self.offset(a,n);return self.data[o:o+n]
    def owner(self,a):
        i=bisect.bisect_right(self.starts,a)-1
        if i<0:return None
        start=self.starts[i];return start if a<self.fdes[start] else None
    def insns(self,a,end):
        rows=list(self.md.disasm(self.read(a,end-a),a))
        need(rows and rows[-1].address+rows[-1].size==end,'incomplete disassembly')
        return rows
    def ptr(self,a):
        if a in self.reloc:
            info,add=self.reloc[a];need(info==8,'not RELATIVE');return add
        return struct.unpack('<Q',self.read(a,8))[0]

import os
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

START, END = 0x47aaa80, 0x47aace0
TABLE, DESCRIPTOR = 0x7e7b6c, 0x6497718

def original(im):
    need(im.fdes.get(START)==END,'exact FDE extent')
    rows=im.insns(START,END); by={i.address:i for i in rows}
    # These checks are independent of the full ELF digest and any relocation mask.
    for a,mn,ops in [(0x47aaa88,'cmp','rcx, 0xa'),(0x47aaaa9,'je','0x47aaaea'),
                    (0x47aaab5,'call','0x4a683a0'),(0x47aac8f,'call','0x4e2f7a0'),
                    (0x47aaaee,'movzx','edx, byte ptr [rsi + 0x21]'),
                    (0x47aab99,'cmp','edi, 0x11'),(0x47aac94,'cmp','byte ptr [rsp + 0x28], 1')]:
        need((by[a].mnemonic,by[a].op_str)==(mn,ops),'instruction contract '+hex(a))
    need(im.ptr(DESCRIPTOR)==0x90e37c,'error descriptor pointer')
    need(im.read(im.ptr(DESCRIPTOR),27)==b'failed to fill whole buffer','error descriptor text')
    need(im.read(DESCRIPTOR+8,16)==struct.pack('<QQ',27,37),'error descriptor fields')
    table=[TABLE+x for x in struct.unpack('<18i',im.read(TABLE,72))]
    need(all(t in by for t in table),'switch instruction boundaries')
    need(table==[START+x for x in [302,351,403,227,227,227,227,227,227,227,227,227,227,441,448,341,389,396]],'complete extension switch')
    caller=im.insns(0x5472380,im.fdes[0x5472380]); cb={i.address:i for i in caller}
    # Parent-provided EvmTxHash is not the extension sentinel.
    site=next(i for i in caller if i.mnemonic=='call' and i.op_str==hex(START))
    prefix=[i for i in caller if site.address-24<=i.address<site.address]
    need(any(i.mnemonic=='mov' and i.op_str=='ecx, 9' for i in prefix),'caller name length')
    lea=next(i for i in prefix if i.mnemonic=='lea' and i.op_str.startswith('rdx,'))
    need(lea.address+lea.size+lea.operands[1].mem.disp==0x93ea98,'caller name pointer')
    need(im.read(0x93ea98,9)==b'EvmTxHash','caller name spelling')
    cfg=[]
    for i in rows:
        if i.group(capstone.CS_GRP_JUMP):
            if i.operands[0].type==X86_OP_IMM:
                need(i.operands[0].imm in by,'direct CFG boundary')
                cfg.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
            else: need(i.address==0x47aabac,'only recorded indirect switch')
    return {'fde':[hex(START),hex(END)],'file_offset':hex(im.offset(START,END-START)),
            'body_sha256':hashlib.sha256(im.read(START,END-START)).hexdigest(),
            'instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in rows],
            'cfg':cfg,'switch_bytes':im.read(TABLE,72).hex(),'switch_targets':[hex(x) for x in table],
            'descriptor_bytes':im.read(DESCRIPTOR,24).hex(),'descriptor_target':hex(im.ptr(DESCRIPTOR)),
            'caller_fde':[hex(0x5472380),hex(im.fdes[0x5472380])],
            'caller_instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in prefix+[site]]}

def source_object(build):
    found=[]
    for p in sorted((build/'release/deps').glob('*rcgu.o')):
        with p.open('rb') as f:
            if f.read(4)!=b'\x7fELF':continue
            f.seek(0);e=ELFFile(f);sy=e.get_section_by_name('.symtab')
            for s in sy.iter_symbols():
                if s['st_size'] and '26deserialize_newtype_struct' in s.name and '9EvmTxHash' in s.name:
                    found.append(p)
    need(len(found)==1,'one complete compiled adapter')
    return found[0]

def compare(im, path):
    with path.open('rb') as f:
        e=ELFFile(f);sy=e.get_section_by_name('.symtab')
        s=next(s for s in sy.iter_symbols() if s['st_size'] and '26deserialize_newtype_struct' in s.name and '9EvmTxHash' in s.name)
        def data(sym):
            return e.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
        def rels(index):
            return [r for rs in e.iter_sections() if rs['sh_type']=='SHT_RELA' and rs['sh_info']==index for r in rs.iter_relocations()]
        code=data(s);target=im.read(START,END-START)
        need(len(code)==len(target)==608,'full source and target extents')
        reloc=rels(s['st_shndx']);need([r['r_offset'] for r in reloc]==[54,176,236,289,528],'exact compiler relocations')
        mask=set();bindings=[]
        for r in reloc:
            off=r['r_offset'];sym=sy.get_symbol(r['r_info_sym'])
            need(r['r_addend']==-4 and r['r_info_type'] in [2,4],'PC-relative compiler relocation')
            dest=START+off+4+struct.unpack_from('<i',target,off)[0]
            mask.update(range(off,off+4))
            if off==54:
                need(dest==0x4a683a0 and '9any_inner' in sym.name and 'FixedVisitorKj20_' in sym.name,'normal payload binding')
            elif off==528:
                need(dest==0x4e2f7a0 and '15ExtDeserializer' in sym.name and 'FixedBytesKj20_' in sym.name,'extension payload binding')
            elif off in [176,236]:
                need(dest==DESCRIPTOR,'EOF data binding')
                blob=data(sym);need(len(blob)==24 and blob[8:]==im.read(DESCRIPTOR+8,16),'complete error data object')
                rr=rels(sym['st_shndx']);need(len(rr)==1 and rr[0]['r_offset']==0 and rr[0]['r_info_type']==1 and rr[0]['r_addend']==0,'descriptor pointer relocation')
                text_sym=sy.get_symbol(rr[0]['r_info_sym'])
                need(data(text_sym)==im.read(im.ptr(DESCRIPTOR),27),'complete descriptor pointee')
            else:
                need(dest==TABLE,'jump table binding')
                rs=rels(sym['st_shndx']);need(len(rs)==18,'complete source switch')
                source_targets=[]
                for j,rr in enumerate(rs):
                    need(rr['r_offset']==4*j and rr['r_info_type']==2,'table relocation encoding')
                    ss=sy.get_symbol(rr['r_info_sym']);need(ss['st_shndx']==s['st_shndx'],'table target section')
                    source_targets.append(START+ss['st_value']+rr['r_addend']-rr['r_offset']-s['st_value'])
                need(source_targets==[TABLE+x for x in struct.unpack('<18i',im.read(TABLE,72))],'all switch destinations equal')
            bindings.append({'offset':off,'type':r['r_info_type'],'addend':r['r_addend'],'target':hex(dest),'source_symbol':sym.name or e.get_section(sym['st_shndx']).name})
        need(all(a==b for i,(a,b) in enumerate(zip(code,target)) if i not in mask),'nonrelocation bytes equal')
        return {'source_body_sha256':hashlib.sha256(code).hexdigest(),'source_bytes':len(code),
                'target_bytes':len(target),'raw_equal_bytes':sum(a==b for a,b in zip(code,target)),
                'relocation_bytes':len(mask),'nonrelocation_equal_bytes':len(code)-len(mask),
                'relocations':bindings,'data_objects':{'switch':72,'error_descriptor':24,'error_text':27}}

def controls(im, obj):
    results=[]
    # Bypass global digest. Mutations must be rejected by semantic/data/comparison checks.
    for addr in [0x47aaa88,0x47aaaa9,0x47aaab6,0x47aac90,0x47aab9b,0x47aaca0,TABLE,TABLE+68,DESCRIPTOR+8,0x90e37c,0x93ea98]:
        off=im.offset(addr,1);old=im.data
        changed=bytearray(old);changed[off]^=1;im.data=bytes(changed)
        try:
            try: original(im);compare(im,obj)
            except ValueError:results.append(hex(addr))
            else:raise RuntimeError('mutation accepted '+hex(addr))
        finally:im.data=old
    old_reloc=im.reloc[DESCRIPTOR]
    im.reloc[DESCRIPTOR]=(8,old_reloc[1]+1)
    try:
        try:original(im)
        except ValueError:results.append('descriptor relocation')
        else:raise RuntimeError('descriptor relocation accepted')
    finally:im.reloc[DESCRIPTOR]=old_reloc
    old=im.fdes[START]
    im.fdes[START]=END-1
    try:
        try:original(im)
        except ValueError:results.append('shortened FDE')
        else:raise RuntimeError('shortened FDE accepted')
    finally:im.fdes[START]=old
    need(im.owner(START)==START and im.owner(START+1)==START and im.owner(END)!=START,'half-open FDE control')
    return results

def context(im):
    refs=[];cache={};raw=im.section('.text');base=im.sec('.text')['address']
    for m in re.finditer(b'\xe8',raw):
        o=m.start()
        if o+5>len(raw) or base+o+5+struct.unpack_from('<i',raw,o+1)[0]!=START:continue
        a=base+o;owner=im.owner(a)
        if owner is None:continue
        if owner not in cache:cache[owner]={i.address:i for i in im.insns(owner,im.fdes[owner])}
        i=cache[owner].get(a)
        if i and i.mnemonic=='call' and i.op_str==hex(START):refs.append([hex(a),hex(owner),i.bytes.hex()])
    pins=[]
    for a in [0x5472380,0x4a683a0,0x4e2f7a0]:
        b=im.fdes[a];pins.append([hex(a),hex(b),hashlib.sha256(im.read(a,b-a)).hexdigest()])
    return {'validated_direct_callers':refs,'context_fde_pins':pins}

def helper_extents(build, comparison, im):
    wanted={r['source_symbol']:r['target'] for r in comparison['relocations'] if r['offset'] in [54,528]};out={}
    for p in (build/'release/deps').glob('*rcgu.o'):
        with p.open('rb') as f:
            if f.read(4)!=b'\x7fELF':continue
            f.seek(0);e=ELFFile(f)
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s.name in wanted and s['st_size']:
                    target=int(wanted[s.name],16)
                    out[wanted[s.name]]={'source_bytes':s['st_size'],'target_bytes':im.fdes[target]-target,'status':'extent mismatch; not matched here'}
    need(len(out)==2,'both source helper definitions found')
    need(all(x['source_bytes']!=x['target_bytes'] for x in out.values()),'preserved helper mismatches')
    return out

def main():
    os.chdir(ROOT)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(raw).hexdigest()==DIGEST,'target digest')
    im=Image(raw);obs=original(im);obs.update(context(im))
    if '--record' in sys.argv:(PACKET/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    else:need(obs==json.loads((PACKET/'observations.json').read_text(encoding="utf-8")),'retained original observations')
    env=os.environ.copy();env['RUSTFLAGS']='-C save-temps -C symbol-mangling-version=v0';env['CARGO_BUILD_JOBS']='2'
    manifest=PACKET/'probe/Cargo.toml'
    reports=[]
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='action-wire-evm-newtype-',dir=ROOT/'work') as temp:
        for n in range(2):
            build=Path(temp)/str(n);env['CARGO_TARGET_DIR']=str(build)
            subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','-j2','--manifest-path',str(manifest)],env=env,check=True)
            obj=source_object(build);report=compare(im,obj);report['helper_gaps']=helper_extents(build,report,im);reports.append(report)
            if n==0:
                negatives=controls(im,obj)
                subprocess.run(['cargo','+1.95.0','test','--offline','--locked','-j2','--manifest-path',str(manifest)],env=env,check=True)
        need(reports[0]==reports[1],'two fresh complete helper builds agree')
    print(json.dumps({'target_sha256':DIGEST,'comparison':reports[0],'two_builds_equal':True,'corruption_controls_rejected':negatives},indent=2))

if __name__=='__main__':main()
