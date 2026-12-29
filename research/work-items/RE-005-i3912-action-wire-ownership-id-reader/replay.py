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
class Objects:
    def __init__(self,build):
        self.entries=[];self.defs={};self.relocation_cache={}
        for path in sorted((build/'release/deps').glob('delayed_id_probe*.rcgu.o')):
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
        if hasattr(self,"cached_reader"):return self.cached_reader
        found=[]
        for e,sy in self.entries:
            for s in sy.iter_symbols():
                if s['st_size'] and all(x in s.name for x in ['18deserialize_struct','7StrRead','15DelayedActionId']):found.append(((e,sy),s))
        need(len(found)==1,'one DelayedActionId StrRead reader')
        self.cached_reader=found[0]
        return self.cached_reader


START, END = 0x1e5d850, 0x1e5dfee
# Original operand destinations; these are explicit call-role placements, not
# independently reconstructed callee bodies. Data destinations are fully checked.
BASES = {108:0x1d75420,201:0x1db9350,257:0x1d77b70,381:0x1dbe700,422:0x1d772e0,478:0x1dbe700,527:0x1d77cf0,567:0x1d77620,601:0x1daeb80,619:0x1daeb80,635:0x64df4a0,646:0x2cf8390,682:0x1d75420,747:0x1db9350,824:0x64e08f8,1115:0x1d75560,1226:0x1d75420,1263:0x1d772e0,1298:0x1d77620,1401:0x6421d78,1408:0x6420058,1415:0x2cf1300,1451:0x1d75420,1460:0x5d224b,1491:0x24a7c50,1503:0x4325c4,1513:0x2e31fb0,1528:0x6421d78,1535:0x6420058,1551:0x2cf1300,1566:0x459c78,1597:0x24a7c50,1609:0x4325c4,1619:0x2e31fb0,1659:0x64247d0,1672:0x1d76fd0,1701:0x459c78,1724:0x5d224b,1755:0x24a7c50,1767:0x43351a,1779:0x64229e8,1785:0x64df520,1792:0x6424458,1798:0x64df848,1805:0x6424440,1811:0x64df848,1818:0x6424440,1824:0x64df520,1833:0x6424458,1839:0x64df520,1857:0x1d92520,1873:0x1d92520,1894:0x64df4a0,1902:0x63f0a50,1916:0x1d92520,1932:0x1d92520,1940:0x63f0a50,1946:0x64df4c0}
LITERALS={1460:b'height',1724:b'height',1566:b'tx_index',1701:b'tx_index',1503:bytes.fromhex('0f6d697373696e67206669656c642060c0016000'),1609:bytes.fromhex('0f6d697373696e67206669656c642060c0016000'),1767:bytes.fromhex('116475706c6963617465206669656c642060c0016000')}
DESCRIPTORS={1401:16,1528:16,1408:32,1535:32,1659:32,1779:24,1792:24,1805:24,1818:24,1833:24}

def symname(objects,unit,s):
    if s.name:return s.name
    e,sy,t=objects.resolve(unit,s)
    return s.name or e.get_section(t['st_shndx']).name

def original(im):
    need(im.fdes.get(START)==END,'complete ID reader FDE')
    rows=im.insns(START,END);by={i.address:i for i in rows};cfg=[];calls=[]
    for i in rows:
        if i.group(capstone.CS_GRP_JUMP):
            need(i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by,'aligned internal CFG')
            cfg.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=='call':calls.append([hex(i.address),i.bytes.hex(),i.op_str])
    parent=im.insns(0x1f5ab90,im.fdes[0x1f5ab90])
    incoming=[[hex(i.address),i.bytes.hex()] for i in parent if i.mnemonic=='call' and i.op_str==hex(START)]
    need(incoming and incoming[0][0]=='0x1f5b152','envelope ID edge')
    selected=[]
    for lo,hi in [(0x1e5d96c,0x1e5d979),(0x1e5dba0,0x1e5dbe0),(0x1e5dc30,0x1e5dc40),(0x1e5dd28,0x1e5dd86),(0x1e5dda7,0x1e5ddc6)]:
        selected.extend([[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in im.insns(lo,hi)])
    return {'target':DIGEST,'fde':[hex(START),hex(END)],'file_offset':hex(im.offset(START,END-START)),
        'sha256':hashlib.sha256(im.read(START,END-START)).hexdigest(),'cfg':cfg,'calls':calls,'envelope_calls':incoming,
        'parent_fde':[hex(0x1f5ab90),hex(im.fdes[0x1f5ab90])],'selected_instructions':selected,
        'data':{hex(BASES[o]):im.read(BASES[o],n).hex() for o,n in DESCRIPTORS.items()},
        'literal_bytes':{hex(BASES[o]):im.read(BASES[o],len(v)).hex() for o,v in LITERALS.items()}}

SLOTS={0x64df4a0:104193584,0x64e08f8:96824160,0x64df520:23600544,0x64df848:23600704,0x64df4c0:23596203}

def check_roles(objects,unit,relocs):
    if hasattr(objects,'roles_checked'):return
    roles=json.loads((PACKET/'call-roles.json').read_text(encoding="utf-8"))
    names=[re.sub(r'\.llvm\.\d+$','',symname(objects,unit,t).removeprefix('.text.')) for r,t in relocs]
    plain=subprocess.check_output(['c++filt'],input='\n'.join(names)+'\n',text=True).splitlines()
    need(len(plain)==len(relocs),'demangler row count')
    for (r,t),name in zip(relocs,plain):
        off=str(r['r_offset'])
        if off in roles:
            short=re.sub(r'\[[0-9a-f]{12,16}\]','',name)
            short=re.sub(r'\b(?!at_)\w+::(?=\w)','',short)
            need(short==roles[off],'source callee role '+off)
    objects.roles_checked=True

def compare(im,objects):
    need(im.fdes.get(START)==END,'complete ID reader FDE')
    unit,s=objects.reader();need(s['st_size']==END-START,'complete source extent')
    raw=objects.read(unit,s,s['st_size']);linked=bytearray(raw);relocs=objects.rels(unit,s)
    need([r['r_offset'] for r,t in relocs]==list(BASES),'all 58 relocation offsets')
    check_roles(objects,unit,relocs)
    for slot,target in SLOTS.items():need(im.ptr(slot)==target,'call slot binding')
    report=[];data=[]
    for r,t in relocs:
        off=r['r_offset'];base=BASES[off];kind=r['r_info_type']
        need(r['r_addend']==-4 and kind in (2,4,9),'actual PC-relative relocation')
        if off in LITERALS:
            literal=LITERALS[off]
            need(objects.read(unit,t,len(literal))==literal==im.read(base,len(literal)),'full literal '+str(off))
            data.append([hex(base),len(literal),hashlib.sha256(literal).hexdigest()])
        elif off in DESCRIPTORS:
            n=DESCRIPTORS[off];source=bytearray(objects.read(unit,t,n))
            pointer=24 if n==32 else 0
            u,st,add=objects.pointer(unit,t,pointer)
            target=im.ptr(base+pointer)
            if n==32:
                role='8Expected3fmt'
                need(role in symname(objects,u,st),'expected formatter role')
                # Table function pointer identity is addressed separately; no full
                # formatter body credit is assigned by substituting its address.
                need(target==({1408:0x5c4f180,1535:0x5c4f180,1659:0x2773870}[off]),'formatter pointer')
                need(target in im.fdes,'formatter FDE start')
            else:
                length=struct.unpack_from('<Q',source,8)[0]
                need(objects.read(u,st,length,add)==im.read(target,length),'complete descriptor pointee '+str(off))
                data.append([hex(target),length,hashlib.sha256(im.read(target,length)).hexdigest()])
            struct.pack_into('<Q',source,pointer,target)
            target_data=bytearray(im.read(base,n));struct.pack_into('<Q',target_data,pointer,target)
            need(source==target_data,'all descriptor scalar bytes '+str(off))
            data.append([hex(base),n,hashlib.sha256(source).hexdigest()])
        else:
            need(kind in (4,9) or off in (1491,1597,1755),'only calls/function addresses remain')
        struct.pack_into('<i',linked,off,base-4-(START+off))
        report.append({'offset':off,'kind':kind,'addend':-4,'base':hex(base),'symbol':symname(objects,unit,t)})
    target=im.read(START,END-START)
    need(linked==target,'entire relocated ID reader')
    return {'source_bytes':len(raw),'target_bytes':len(target),'raw_equal_bytes':sum(a==b for a,b in zip(raw,target)),
        'linked_equal_bytes':len(target),'source_sha256':hashlib.sha256(raw).hexdigest(),'linked_sha256':hashlib.sha256(linked).hexdigest(),
        'relocations':report,'data':sorted(set(tuple(x) for x in data))}

def controls(im,objects):
    im.data=bytearray(im.data);rejected=0
    for j in range(END-START):
        at=im.offset(START+j,1);im.data[at]^=1
        try:
            try:compare(im,objects)
            except ValueError:rejected+=1
            else:raise RuntimeError('body flip accepted '+str(j))
        finally:im.data[at]^=1
    data_addresses=set(BASES[o] for o in LITERALS)
    for off,n in DESCRIPTORS.items():
        a=BASES[off];data_addresses.add(a+8)
        if n!=32:data_addresses.add(im.ptr(a))
        if n==24:data_addresses.add(a+16)
    for a in sorted(data_addresses):
        pos=im.offset(a,1);im.data[pos]^=1
        try:
            try:compare(im,objects)
            except ValueError:pass
            else:raise RuntimeError('data flip accepted '+hex(a))
        finally:im.data[pos]^=1
    pointer_slots=set(BASES[o]+(24 if n==32 else 0) for o,n in DESCRIPTORS.items()) | set(SLOTS)
    for a in pointer_slots:
        old=im.reloc[a];im.reloc[a]=(old[0],old[1]+1)
        try:
            try:compare(im,objects)
            except ValueError:pass
            else:raise RuntimeError('pointer shift accepted '+hex(a))
        finally:im.reloc[a]=old
    for end in [END-1,END+1]:
        im.fdes[START]=end
        try:
            try:compare(im,objects)
            except ValueError:pass
            else:raise RuntimeError('wrong FDE accepted')
        finally:im.fdes[START]=END
    need(im.owner(START)==START and im.owner(END-1)==START and im.owner(END)!=START,'half-open FDE controls')
    return {'body_flips':rejected,'data_flips':len(data_addresses),'pointer_shifts':len(pointer_slots),'fde_changes':2}

def main():
    os.chdir(ROOT)
    for path,digest in json.loads((PACKET/'inputs.json').read_text(encoding="utf-8")).items():need(hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest,'source input '+path)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(raw).hexdigest()==DIGEST,'target digest');im=Image(raw);obs=original(im)
    if '--record' in sys.argv:(PACKET/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    else:need(obs==json.loads((PACKET/'observations.json').read_text(encoding="utf-8")),'retained observations')
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2';env['CARGO_INCREMENTAL']='0'
    vendor=ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    env['RUSTFLAGS']='-Csymbol-mangling-version=v0 --remap-path-prefix='+str(vendor)+'=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json'
    reports=[];(ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='action-id-reader-',dir=ROOT/'work') as tmp:
        for n in range(2):
            build=Path(tmp)/str(n);env['CARGO_TARGET_DIR']=str(build)
            subprocess.run(['cargo','+1.95.0','rustc','--bin','delayed_id_probe','--features','compile-reader','--offline','--locked','-j2','--release','--manifest-path',str(PACKET/'probe/Cargo.toml'),'--','-Csave-temps','-Clinker=true'],env=env,check=True)
            objects=Objects(build);reports.append(compare(im,objects))
            if n==0:
                negative=controls(im,objects)
                subprocess.run(['cargo','+1.95.0','test','--offline','--locked','-j2','--manifest-path',str(PACKET/'probe/Cargo.toml'),'--test','id_boundaries'],env=env,check=True)
        need(reports[0]==reports[1],'two clean builds agree')
    print(json.dumps({'target':DIGEST,'comparison':reports[0],'controls':negative,'two_builds_equal':True},indent=2))
if __name__=='__main__':main()
