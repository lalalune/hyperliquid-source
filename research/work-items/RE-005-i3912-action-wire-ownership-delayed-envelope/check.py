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
BOUNDS = {0x22a3220:0x22a3345, 0x1f5ab90:0x1f5c340, 0x2675fd0:0x2676200,
          0x2773510:0x2773529, 0x38aeb70:0x38aeda0,
          0x3fd7b40:0x3fd9318, 0x58cef40:0x58cf0e0,
          0x4d9c800:0x4d9c819}
# Selected original instruction ranges: ownership, key discrimination, presence,
# child calls, result projection, vector success/error cleanup, byte-input boundary.
RANGES = [(0x22a328c,0x22a3309),(0x2676030,0x267604f),(0x2676070,0x26760a6),
 (0x26760f0,0x2676170),(0x38aec10,0x38aec46),
 (0x1f5ac21,0x1f5ac33),(0x1f5ac6a,0x1f5aca7),
 (0x1f5ad23,0x1f5ad58),(0x1f5ada4,0x1f5adcf),
 (0x1f5ae1b,0x1f5ae32),(0x1f5ae7e,0x1f5aee0),
 (0x1f5af2c,0x1f5af56),(0x1f5afc7,0x1f5afd8),
 (0x1f5aff4,0x1f5b01c),(0x1f5b081,0x1f5b08c),
 (0x1f5b0d8,0x1f5b0e4),(0x1f5b147,0x1f5b165),
 (0x1f5b1da,0x1f5b1f9),(0x1f5b260,0x1f5b28a),
 (0x1f5b2a6,0x1f5b2dd),(0x1f5b2f9,0x1f5b321),
 (0x1f5b6bf,0x1f5b6df),(0x1f5bc97,0x1f5bca7),
 (0x1f5bce4,0x1f5bcf7),(0x1f5bd0d,0x1f5bd42),
 (0x1f5bd6f,0x1f5bd83),(0x1f5b7d9,0x1f5b7f7),
 (0x2773510,0x2773529),(0x4d9c800,0x4d9c819),
 (0x58cefc1,0x58cefde),(0x58cefe1,0x58cf04d),
 (0x58cf083,0x58cf0a1)]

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

def collect(im):
    bodies=[]
    decoded={}
    for start,end in BOUNDS.items():
        need(im.fdes.get(start)==end,'FDE boundary mismatch')
        decoded[start]=im.insns(start,end)
        bodies.append({'start':hex(start),'end':hex(end),'file_offset':hex(im.offset(start,end-start)),
                       'sha256':hashlib.sha256(im.read(start,end-start)).hexdigest()})
    need(im.read(0x7b9c4b,20)==b'struct DelayedAction','formatter text')
    primary={i.address:i for i in decoded[0x1f5ab90]}
    # Literal comparisons establish the names selected by the length switch.
    for a,value in [(0x1f5ad41,0x6469),(0x1f5ada6,0x69746361),
                    (0x1f5adb1,0x6e6f),(0x1f5ae1b,0x72657375),
                    (0x1f5ae81,0x746e6f72665f7369),(0x1f5ae92,0x646e65746e6f7266),
                    (0x1f5aeab,0x73616364616f7262),(0x1f5aebc,0x7265747361636461),
                    (0x1f5af2f,0x5f73657269707865),(0x1f5af40,0x72657466615f7365)]:
        need(primary[a].operands[-1].type==X86_OP_IMM and primary[a].operands[-1].imm==value,
             'field comparison immediate')
    instructions=[]
    for start,end in RANGES:
        owner=im.owner(start);need(owner in BOUNDS and end<=BOUNDS[owner],'range ownership')
        all_ins={i.address:i for i in decoded[owner]}
        need(start in all_ins and (end==BOUNDS[owner] or end in all_ins),f'range splits instruction {start:x}..{end:x}')
        for i in decoded[owner]:
            if start<=i.address<end:
                instructions.append({'va':hex(i.address),'fde':hex(owner),'bytes':i.bytes.hex(),
                                     'asm':i.mnemonic+' '+i.op_str})
    # Struct field slices are relocation-backed, not guessed from string adjacency.
    fields=[]
    for table in [0x643b200,0x64765e8]:
        names=[]
        for k in range(6):
            slot=table+16*k;ptr=im.ptr(slot);size=struct.unpack('<Q',im.read(slot+8,8))[0]
            need(size<32,'field length');names.append(im.read(ptr,size).decode())
        need(names==['user','action','id','is_frontend','expires_after','broadcaster'],'schema fields')
        fields.append({'table':hex(table),'names':names})
    # Length-minus-two switch. All targets must be real instruction boundaries.
    table=0x5d1a60
    targets=[table+x for x in struct.unpack('<12i',im.read(table,48))]
    want=[0x1f5ad41,0x1f5af60,0x1f5ae1b,0x1f5af60,0x1f5ada4,
          0x1f5af60,0x1f5af60,0x1f5af60,0x1f5af60,0x1f5ae7e,0x1f5af60,0x1f5af2c]
    need(targets==want,'key length switch')
    boundaries={i.address for i in decoded[0x1f5ab90]}
    need(all(t in boundaries for t in targets),'switch target not instruction')
    vtables=[]
    for slot,target in [(0x6426888,0x2773510),(0x649a970,0x4d9c800)]:
        need(im.ptr(slot)==target,'formatter vtable');vtables.append([hex(slot),hex(target)])
    calls=[]
    for owner in [0x22a3220,0x1f5ab90,0x2675fd0,0x38aeb70,0x58cef40]:
        for i in decoded[owner]:
            if i.mnemonic!='call':continue
            op=i.operands[0]
            if op.type==X86_OP_IMM:dest=op.imm;kind='direct'
            elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:dest=i.address+i.size+op.mem.disp;kind='slot'
            else:continue
            calls.append({'site':hex(i.address),'owner':hex(owner),'kind':kind,'destination':hex(dest)})
    # Full .text byte scan is only a prefilter. Accept an E8 candidate only after
    # decoding its entire authenticated FDE from its actual start.
    wanted={0x1f5ab90,0x2675fd0,0x3fd7b40,0x38aeb70}
    t=im.sec('.text');raw=im.section('.text');xrefs=[];cache={}
    for m in re.finditer(b'\xe8',raw):
        off=m.start()
        if off+5>len(raw):continue
        a=t['address']+off;dst=a+5+struct.unpack_from('<i',raw,off+1)[0]
        if dst not in wanted:continue
        owner=im.owner(a)
        if owner is None:continue
        if owner not in cache:cache[owner]={i.address:i for i in im.insns(owner,im.fdes[owner])}
        i=cache[owner].get(a)
        if i and i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dst:
            xrefs.append({'site':hex(a),'owner':hex(owner),'owner_end':hex(im.fdes[owner]),
                          'owner_sha256':hashlib.sha256(im.read(owner,im.fdes[owner]-owner)).hexdigest(),
                          'bytes':i.bytes.hex(),'target':hex(dst)})
    return {'target_sha256':DIGEST,'fdes':bodies,'instructions':instructions,
            'fields':fields,'length_switch':{'va':hex(table),'raw':im.read(table,48).hex(),
            'targets':[hex(x) for x in targets]},'vtables':vtables,'calls':calls,'direct_xrefs':xrefs}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(data).hexdigest()==DIGEST,'target digest')
    im=Image(data);result=collect(im)
    path=PACKET/'observations.json'
    if '--write' in sys.argv:
        path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:need(result==json.loads(path.read_text(encoding="utf-8")),'saved observation mismatch')
    print('PASS: authenticated FDEs, schema tables, instruction ranges, call edges and key switch')
    print(f"{len(result['fdes'])} bounded bodies; {len(result['instructions'])} selected instructions; {len(result['direct_xrefs'])} direct caller edges")
    # Controls test the semantic/structural layer with the global digest check
    # deliberately omitted; changed bytes are never written into the artifact.
    for label,a in [('key table',0x5d1a60),('field length',0x643b208),('field spelling',0x1f5ad44)]:
        mutant=bytearray(data);mutant[im.offset(a,1)]^=1
        try:collect(Image(mutant))
        except (ValueError,UnicodeDecodeError):print('REJECT:',label)
        else:raise ValueError('mutation accepted: '+label)
    slot=0x6426888
    original=im.reloc[slot];im.reloc[slot]=(8,0x2773511)
    try: collect(im)
    except ValueError: print('REJECT: shifted formatter relocation')
    else: raise ValueError('mutated relocation accepted')
    im.reloc[slot]=original
    # Full-body equality independently rejects opcode changes outside selected spans.
    mutant=bytearray(data);mutant[im.offset(0x2675fd0,1)]^=1
    need(hashlib.sha256(mutant[im.offset(0x2675fd0,560):im.offset(0x2675fd0,560)+560]).hexdigest()!=next(r['sha256'] for r in result['fdes'] if r['start']=='0x2675fd0'),'body mutation')
    print('REJECT: owner opcode mutation by body hash')
    need(im.fdes.get(0x1f5ab91)!=0x1f5c340,'shifted FDE accepted')
    need(im.owner(0x1f5c33f)==0x1f5ab90 and im.owner(0x1f5c340)!=0x1f5ab90,'half-open FDE boundary')
    print('PASS: shifted-start and exclusive-end controls')
    print('capstone',capstone.__version__,'python',sys.version.split()[0])
if __name__=='__main__':main()
