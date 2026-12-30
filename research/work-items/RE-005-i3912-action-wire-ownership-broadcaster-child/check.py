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

# All bounds are authenticated .eh_frame FDEs, cross-checked with .eh_frame_hdr.
BOUNDS = {0x1f5ab90:0x1f5c340, 0x22ec630:0x22ec9a7,
          0x1def2b0:0x1def477,0x1e22c50:0x1e22dab,0x298e150:0x298e7fe}
RANGES = [(0x22ec657,0x22ec661),(0x1f5ac80,0x1f5ac88),(0x1f5aed2,0x1f5aee0),(0x1f5b8aa,0x1f5b8b3),(0x1f5b2f9,0x1f5b362),(0x1f5bc2d,0x1f5bc77),
 (0x22ec6a1,0x22ec6e7),(0x22ec711,0x22ec741),
 (0x22ec754,0x22ec77b),(0x22ec797,0x22ec7d1),
 (0x22ec7f0,0x22ec838),(0x22ec846,0x22ec87b),
 (0x22ec8c0,0x22ec929),
 (0x1def355,0x1def3aa),(0x1def3fc,0x1def41a),
 (0x1def429,0x1def46a),
 (0x1e22d06,0x1e22d59),
 (0x298e373,0x298e3ef)]

def semantic(im):
    need(im.read(im.ptr(0x6422a70),15)==b'newtype variant','bare-string expectation')
    need(im.read(0x5eac0a,14)==b'EvmBroadcaster','variant spelling')
    for slot,ptr,n in [(0x642d130,0x5eac0a,3),(0x642d140,0x5eac0d,11)]:
        need(im.ptr(slot)==ptr,'variant relocation')
        need(struct.unpack('<Q',im.read(slot+8,8))[0]==n,'variant length')
    d={i.address:i for a,b in BOUNDS.items() for i in im.insns(a,b)}
    for site,dst in [(0x1f5b2ff,0x22ec630),(0x22ec6ac,0x1e22c50),
                     (0x22ec719,0x1def2b0),(0x22ec76b,0x298e150),
                     (0x22ec7c8,0x1e3e180)]:
        i=d[site];need(i.mnemonic=='call' and i.operands[0].imm==dst,'child edge')
    need(d[0x22ec904].mnemonic=='jne','closing-token branch polarity')
    for site,text in [(0x22ec900,'r8d, 0x7d'),(0x22ec904,'0x22ec954'),
        (0x22ec72c,'ecx, 2'),(0x22ec7c2,'rsi, rsp'),
        (0x22ec82c,'byte ptr [rsp + 0x29], 0'),
        (0x22ec871,'byte ptr [rsp + 0x29], 1'),
        (0x22ec75d,'byte ptr [rbx], 1'),
        (0x22ec921,'xmmword ptr [rbx + 1], xmm0'),
        (0x1def405,'rdi, 0x3a'),(0x1f5bc2d,'r12b, 2'),
        (0x298e382,'r8d, 0x20')]:
        need(d[site].op_str==text,'semantic operand '+hex(site))

def collect(im):
    semantic(im)
    fdes=[];decoded={};cfg=[];calls=[]
    for a,b in BOUNDS.items():
        need(im.fdes.get(a)==b,'FDE bound')
        rows=im.insns(a,b);decoded[a]={i.address:i for i in rows}
        fdes.append([hex(a),hex(b),hex(im.offset(a,b-a)),hashlib.sha256(im.read(a,b-a)).hexdigest()])
        # All direct branches in the three structural readers must land on a
        # decoded instruction in the same FDE. Payload helper is not CFG-closed.
        if a not in (0x22ec630,0x1def2b0,0x1e22c50): continue
        for i in rows:
            if i.group(capstone.CS_GRP_JUMP):
                need(i.operands[0].type==X86_OP_IMM,'indirect structural branch')
                dst=i.operands[0].imm
                need(dst in decoded[a],'branch boundary')
                cfg.append([hex(i.address),i.mnemonic,hex(dst)])
            if i.mnemonic=='call':
                op=i.operands[0]
                if op.type==X86_OP_IMM: target=op.imm;slot=None
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp;target=im.ptr(slot)
                else:raise ValueError('unresolved register call')
                calls.append([hex(i.address),hex(target),hex(slot) if slot else None])
    selected=[]
    for a,b in RANGES:
        owner=im.owner(a);rows=decoded[owner]
        need(a in rows and (b in rows or b==BOUNDS[owner]),'selected range boundary')
        selected.extend([hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str]
                        for i in rows.values() if a<=i.address<b)
    # Direct E8 xref census: raw scan is only a prefilter, FDE decode validates.
    wanted={0x22ec630,0x1def2b0,0x1e22c50};xrefs=[];cache={}
    text=im.sec('.text');raw=im.section('.text')
    for m in re.finditer(b'\xe8',raw):
        o=m.start()
        if o+5>len(raw):continue
        a=text['address']+o;target=a+5+struct.unpack_from('<i',raw,o+1)[0]
        if target not in wanted:continue
        owner=im.owner(a)
        if owner is None:continue
        if owner not in cache:cache[owner]={i.address:i for i in im.insns(owner,im.fdes[owner])}
        i=cache[owner].get(a)
        if i and i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==target:
            xrefs.append([hex(a),hex(owner),hex(target),i.bytes.hex()])
    return {'digest':DIGEST,'fdes_start_end_fileoffset_sha256':fdes,
            'instructions':selected,'structural_cfg':cfg,'structural_calls':calls,
            'direct_xrefs':xrefs,'bare_name_expectation':{'slot':'0x6422a70','pointer':hex(im.ptr(0x6422a70)),'bytes':im.read(im.ptr(0x6422a70),15).hex()},'variant_table':[[hex(s),hex(im.ptr(s)),im.read(s+8,8).hex()] for s in [0x642d130,0x642d140]]}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(data).hexdigest()==DIGEST,'target digest')
    im=Image(data);actual=collect(im)
    out=PACKET/'observations.json'
    if '--write' in sys.argv:out.write_text(json.dumps(actual,indent=2)+'\n', encoding="utf-8")
    need(actual==json.loads(out.read_text(encoding="utf-8")),'saved observation mismatch')
    # Reuse parsed sections/FDEs to test mutations without relying on digest.
    saved=im.data
    for va in [0x5eac0a,0x642d138,0x22ec904,0x22ec872,0x22ec76c]:
        changed=bytearray(saved);changed[im.offset(va,1)]^=1;im.data=bytes(changed)
        try:semantic(im)
        except (ValueError,KeyError):pass
        else:raise ValueError('mutation accepted '+hex(va))
        finally:im.data=saved
        print('rejected mutation',hex(va))
    old=im.reloc[0x642d130];im.reloc[0x642d130]=(8,0x5eac0d)
    try:semantic(im)
    except ValueError:pass
    else:raise ValueError('relocation mutation accepted')
    finally:im.reloc[0x642d130]=old
    for a,b in BOUNDS.items():
        need(im.owner(a)==a and im.owner(b-1)==a and im.owner(b)!=a,'half-open boundary')
        need(a+1 not in im.fdes,'interior not FDE')
    print('PASS: 5 FDE pins; 3 structural CFGs; selector/child/result/closing-token evidence; 6 corruption controls; 5 half-open FDE controls')
    print('direct xrefs:',json.dumps(actual['direct_xrefs']))
    print('Captured target execution: none. Helper closure and full identity: unproved.')
if __name__=='__main__': main()
