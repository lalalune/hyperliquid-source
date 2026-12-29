#!/usr/bin/env python3
"""MIT. Static ELF ownership checks; never loads or executes captured code."""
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

import io
import os
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
START, END = 0x1def2b0, 0x1def477
# Source-symbol bases, not inferred displacement masks.
BINDINGS = {146:0x64e08f8,182:0x5eac0a,192:0x5eac0a,232:0x5eac0d,
            239:0x5eac0d,328:0x1d75420,380:0x642d130,390:0x2cf1360,
            401:0x2cf8390,445:0x64229e8,451:0x64df520}
GEOMETRY = [(146,9,-4),(182,2,-4),(192,2,-2),(232,2,-4),(239,2,-1),
            (328,4,-4),(380,2,-4),(390,4,-4),(401,4,-4),(445,2,-4),(451,9,-4)]

def original(im):
    need(im.fdes.get(START)==END,'whole reader FDE')
    need(im.ptr(0x64e08f8)==0x5c56b60 and im.ptr(0x64df520)==0x1681da0,'call slot bindings')
    rows=im.insns(START,END); by={i.address:i for i in rows}
    cfg=[]
    for i in rows:
        if i.group(capstone.CS_GRP_JUMP):
            need(i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by,'all CFG branches internal and aligned')
            cfg.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
    parent=im.insns(0x22ec630,im.fdes[0x22ec630])
    call=next(i for i in parent if i.address==0x22ec719)
    need(call.mnemonic=='call' and call.op_str==hex(START),'broadcaster direct call edge')
    for slot,addr,n in [(0x642d130,0x5eac0a,3),(0x642d140,0x5eac0d,11)]:
        need(im.ptr(slot)==addr and im.read(slot+8,8)==struct.pack('<Q',n),'variant descriptor')
    need(im.read(0x5eac0a,14)==b'EvmBroadcaster','exact identifiers')
    need(im.read(0x64229f0,16)==struct.pack('<QII',60,570,9),'location fields')
    need(im.read(im.ptr(0x64229e8),60)==b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs','location path')
    return {'fde':[hex(START),hex(END)],'file_offset':hex(im.offset(START,END-START)),
        'body_sha256':hashlib.sha256(im.read(START,END-START)).hexdigest(),
        'instructions':[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in rows],
        'cfg':cfg,'caller':[hex(call.address),call.bytes.hex(),call.op_str],
        'caller_fde':[hex(0x22ec630),hex(im.fdes[0x22ec630])],
        'caller_sha256':hashlib.sha256(im.read(0x22ec630,im.fdes[0x22ec630]-0x22ec630)).hexdigest(),
        'variant_table_bytes':im.read(0x642d130,32).hex(),
        'location_bytes':im.read(0x64229e8,24).hex(),
        'relocated_pointers':{hex(a):hex(im.ptr(a)) for a in [0x642d130,0x642d140,0x64229e8,0x64e08f8,0x64df520]}}

class Objects:
    def __init__(self,build):
        self.entries=[];self.defs={};self.relocation_cache={}
        for path in sorted((build/'release/deps').glob('broadcaster*.rcgu.o.rcgu.o')):
            raw=path.read_bytes()
            if raw[:4]!=b'\x7fELF':continue
            e=ELFFile(io.BytesIO(raw));sy=e.get_section_by_name('.symtab')
            self.entries.append((e,sy))
            for s in sy.iter_symbols():
                if isinstance(s['st_shndx'],int) and s.name:self.defs.setdefault(s.name,[]).append((e,sy,s))
    def resolve(self,unit,s):
        if isinstance(s['st_shndx'],int):return (*unit,s)
        ds=self.defs.get(s.name,[]);need(len(ds)==1,'unique source definition: '+s.name)
        return ds[0]
    def read(self,unit,s,n,add=0):
        e,sy,s=self.resolve(unit,s);off=s['st_value']+add
        raw=e.get_section(s['st_shndx']).data();need(0<=off and off+n<=len(raw),'source object bounds')
        return raw[off:off+n]
    def rels(self,unit,s):
        e,sy,s=self.resolve(unit,s)
        key=(id(e),s['st_shndx'])
        if key not in self.relocation_cache:
            self.relocation_cache[key]=[(r,sy.get_symbol(r['r_info_sym'])) for rs in e.iter_sections()
                if rs['sh_type']=='SHT_RELA' and rs['sh_info']==s['st_shndx'] for r in rs.iter_relocations()]
        return self.relocation_cache[key]
    def pointer(self,unit,s,offset):
        e,sy,s=self.resolve(unit,s)
        rr=[(r,t) for r,t in self.rels((e,sy),s) if r['r_offset']==s['st_value']+offset]
        need(len(rr)==1,'one data pointer relocation');r,t=rr[0]
        need(r['r_info_type']==1,'absolute 64-bit pointer')
        return (e,sy),t,r['r_addend']
    def reader(self):
        found=[]
        for e,sy in self.entries:
            for s in sy.iter_symbols():
                if s['st_size'] and all(x in s.name for x in ['13VariantAccess','7StrRead','12variant_seed','4Name']):found.append(((e,sy),s))
        need(len(found)==1,'one full StrRead name helper')
        return found[0]

def compare(im,objects):
    unit,s=objects.reader();need(s['st_size']==END-START,'full source extent')
    code=objects.read(unit,s,s['st_size']);relocs=objects.rels(unit,s)
    need([(r['r_offset'],r['r_info_type'],r['r_addend']) for r,t in relocs]==GEOMETRY,'exact compiler relocation geometry')
    linked=bytearray(code);report=[];gaps=[]
    for r,t in relocs:
        off=r['r_offset'];base=BINDINGS[off]
        if off in (182,192):need(objects.read(unit,t,3)==im.read(base,3),'Evm source literal')
        elif off in (232,239):need(objects.read(unit,t,11)==im.read(base,11),'Broadcaster source literal')
        elif off==380:
            need(objects.read(unit,t,32)[8:16]==struct.pack('<Q',3),'first table length')
            need(objects.read(unit,t,32)[24:32]==struct.pack('<Q',11),'second table length')
            for field,n in [(0,3),(16,11)]:
                u,st,add=objects.pointer(unit,t,field)
                need(objects.read(u,st,n,add)==im.read(im.ptr(base+field),n),'complete expected-name table pointee')
        elif off==445:
            need(objects.read(unit,t,24)[8:]==im.read(base+8,16),'complete source location scalar fields')
            u,st,add=objects.pointer(unit,t,0)
            need(objects.read(u,st,60,add)==im.read(im.ptr(base),60),'complete source location path')
        else:
            role={146:'9parse_str',328:'10peek_error',390:'15unknown_variant',401:'12fix_position',451:'24panic_const_add_overflow'}[off]
            need(role in t.name,'source call role')
            dest=im.ptr(base) if off in (146,451) else base
            definitions=objects.defs.get(t.name,[])
            source_sizes=sorted(set(q[2]['st_size'] for q in definitions))
            gaps.append({'offset':off,'role':role,'destination':hex(dest),'target_fde_bytes':im.fdes.get(dest,dest)-dest,'fresh_source_sizes':source_sizes,'status':'callee identity not claimed'})
        value=base+r['r_addend']-(START+off)
        struct.pack_into('<i',linked,off,value)
        report.append({'offset':off,'kind':r['r_info_type'],'addend':r['r_addend'],'base':hex(base),'symbol':t.name})
    need(bytes(linked)==im.read(START,END-START),'complete relocated body equality')
    return {'source_bytes':len(code),'target_bytes':END-START,'raw_equal_bytes':sum(a==b for a,b in zip(code,im.read(START,END-START))),
        'linked_equal_bytes':len(code),'source_sha256':hashlib.sha256(code).hexdigest(),
        'linked_sha256':hashlib.sha256(linked).hexdigest(),'relocations':report,'helper_gaps':gaps,
        'data_bytes':{'variant_table':32,'identifier_strings':14,'location':24,'location_path':60}}

def controls(im,objects):
    rejected=[];original_data=im.data
    # Each byte of the complete measured body is protected, including displacement bytes.
    for j in range(END-START):
        b=bytearray(original_data);b[im.offset(START+j,1)]^=1;im.data=bytes(b)
        try:
            try:compare(im,objects)
            except ValueError:rejected.append(j)
            else:raise RuntimeError('body mutation accepted '+str(j))
        finally:im.data=original_data
    for a in [0x5eac0a,0x5eac0d,0x642d138,0x642d148,0x64229f0,0x64229f8,im.ptr(0x64229e8)]:
        b=bytearray(original_data);b[im.offset(a,1)]^=1;im.data=bytes(b)
        try:
            try:original(im);compare(im,objects)
            except ValueError:pass
            else:raise RuntimeError('data mutation accepted '+hex(a))
        finally:im.data=original_data
    for a in [0x642d130,0x642d140,0x64229e8,0x64e08f8,0x64df520]:
        old=im.reloc[a];im.reloc[a]=(8,old[1]+1)
        try:
            try:original(im);compare(im,objects)
            except ValueError:pass
            else:raise RuntimeError('pointer mutation accepted')
        finally:im.reloc[a]=old
    old=im.fdes[START];im.fdes[START]=END-1
    try:
        try:original(im)
        except ValueError:pass
        else:raise RuntimeError('shortened FDE accepted')
    finally:im.fdes[START]=old
    need(im.owner(START)==START and im.owner(END-1)==START and im.owner(END)!=START,'half-open owner boundaries')
    return {'body_bit_flips':len(rejected),'data_bit_flips':7,'pointer_shifts':5,'shortened_fde':1}

def main():
    os.chdir(ROOT)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(raw).hexdigest()==DIGEST,'node115 digest')
    im=Image(raw);obs=original(im)
    if '--record' in sys.argv:(PACKET/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    else:need(obs==json.loads((PACKET/'observations.json').read_text(encoding="utf-8")),'retained observations')
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2'
    vendor=ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    env['RUSTFLAGS']='-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix='+str(vendor)+'=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json'
    reports=[]
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='aw-name-reader-',dir=ROOT/'work') as tmp:
        for n in range(2):
            build=Path(tmp)/str(n);env['CARGO_TARGET_DIR']=str(build)
            args=['cargo','+1.95.0','--offline','--locked','-j2','--manifest-path',str(PACKET/'probe/Cargo.toml')]
            subprocess.run(args[:2]+['build','--release']+args[2:],env=env,check=True)
            objects=Objects(build);reports.append(compare(im,objects))
            if n==0:
                negative=controls(im,objects)
                subprocess.run(args[:2]+['test']+args[2:],env=env,check=True)
        need(reports[0]==reports[1],'two fresh builds equal')
    print(json.dumps({'target':DIGEST,'comparison':reports[0],'two_builds_equal':True,'negative_controls':negative},indent=2))
if __name__=='__main__':main()
