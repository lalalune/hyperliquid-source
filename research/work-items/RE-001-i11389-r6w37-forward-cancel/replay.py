#!/usr/bin/env python3
"""Packet-local static replay. No target code or comparison executable is run."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = {'handler': 0x16b85b0, 'wrapper': 0x16ba380}
SOURCES = ['request_future.rs','harness.rs','support.rs','main.rs','Cargo.toml','Cargo.lock']

def require(ok, why):
    if not ok: raise ValueError(why)

def digest(b): return hashlib.sha256(b).hexdigest()

class Target:
    def __init__(self, data):
        require(digest(data) == SHA, 'target digest')
        self.data=data
        self.elf=ELFFile(io.BytesIO(data))
        self.sections=list(self.elf.iter_sections())
    def read(self, va, size):
        candidates=[s for s in self.sections if s['sh_type']!='SHT_NOBITS' and s['sh_flags']&2 and s['sh_addr']<=va and va+size<=s['sh_addr']+s['sh_size']]
        require(size>0 and len(candidates)==1,'ambiguous or out-of-range VA')
        s=candidates[0];pos=s['sh_offset']+va-s['sh_addr']
        return self.data[pos:pos+size]
    def fde(self, start):
        hdr=self.elf.get_section_by_name('.eh_frame_hdr');b=hdr.data();base=hdr['sh_addr']
        require(b[:4]==bytes([1,0x1b,3,0x3b]),'unwind header encodings')
        count=struct.unpack_from('<I',b,8)[0]
        require(len(b)>=12+8*count,'truncated unwind header')
        matches=[base+y for x,y in struct.iter_unpack('<ii',b[12:12+8*count]) if base+x==start]
        require(len(matches)==1,'unique indexed FDE')
        sec=self.elf.get_section_by_name('.eh_frame');off=matches[0]-sec['sh_addr']
        cfi=CallFrameInfo(io.BytesIO(sec.data()),sec['sh_size'],sec['sh_addr'],self.elf.get_dwarf_info().structs,for_eh_frame=True)
        entry=cfi._parse_entry_at(off)
        require(entry['initial_location']==start,'FDE start')
        length=entry['address_range']
        return {'start':start,'length':length,'section_offset':off,'record_sha256':digest(sec.data()[off:off+4+entry['length']])}
    def rela(self, va):
        matches=[r for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==va]
        require(len(matches)==1,'unique dynamic relocation')
        r=matches[0];require(r['r_info_type']==8 and r['r_info_sym']==0,'RELATIVE relocation')
        return r['r_addend']

def compare(source, target, refs, start):
    require(len(source)==len(target),'complete extent')
    mask=set()
    for r in refs:
        o=r['offset'];require(r['type'] in (2,4,9,41,42) and r['addend']==-4,'relocation encoding')
        require(0<=o and o+4<=len(source) and not mask.intersection(range(o,o+4)),'relocation range')
        mask.update(range(o,o+4))
        dest=start+o-r['addend']+struct.unpack_from('<i',target,o)[0]
        require(dest==r['target'],'reference destination')
    require(all(a==b for i,(a,b) in enumerate(zip(source,target)) if i not in mask),'unmasked code')
    return dict(length=len(source),raw_equal_bytes=sum(a==b for a,b in zip(source,target)),unmasked_bytes=len(source)-len(mask),relocations=len(refs))

def rejected(fn):
    try:fn()
    except (ValueError,struct.error):return
    raise ValueError('negative control accepted')

def controls(source, target, refs, start):
    n=0
    # Every byte, including displacement bytes, is protected by code or destination checks.
    for i in range(len(target)):
        b=bytearray(target);b[i]^=1
        rejected(lambda:compare(source,b,refs,start));n+=1
    for b in (target[:-1],target+b'\0'):
        rejected(lambda:compare(source,b,refs,start));n+=1
    for i,r in enumerate(refs):
        rejected(lambda:compare(source,target,refs[:i]+refs[i+1:],start));n+=1
        altered=[dict(x) for x in refs];altered[i]['target']^=1
        rejected(lambda:compare(source,target,altered,start));n+=1
    rejected(lambda:compare(source,target,refs,start+1));n+=1
    return n

def expected(symbol):
    if 'request_future..forward' in symbol:return STARTS['handler']
    if 'request_future..respond' in symbol:return STARTS['wrapper']
    for key,va in [('_rjem_sdallocx',0x64df4a0),('drop_slow',0x64e21a0),('_Unwind_Resume',0x63f0a50),('panic_in_cleanup',0x64df4c0),('hashbrown..raw..RawTable',0x16d4db0),('drop_in_place$LT$model..Id',0x16b9760),('drop_in_place$LT$core..option..Option$LT$alloc..boxed..Box',0x16b9880)]:
        if key in symbol:return va
    raise ValueError('unknown source reference: '+symbol)

def record(target):
    from build import build
    funcs=build();records=[];blob=bytearray()
    for group,start in STARTS.items():
        token='forward' if group=='handler' else 'respond'
        names=[n for n in funcs if 'drop_in_place$LT$model..request_future..'+token+'$LT$' in n]
        require(len(names)==1,'unique '+group)
        code,refs=funcs[names[0]]
        for r in refs:r['target']=expected(r['symbol'])
        fde=target.fde(start);body=target.read(start,fde['length'])
        print(group,len(code),fde['length'],flush=True)
        result=compare(code,body,refs,start)
        records.append(dict(group=group,start=start,fde=fde,source_offset=len(blob),source_sha256=digest(code),target_sha256=digest(body),refs=refs,result=result))
        blob.extend(code)
    doc=dict(target_sha256=SHA,source_pins={n:digest((P/n).read_bytes()) for n in SOURCES},records=records)
    (P/'compiled.bin').write_bytes(blob)
    (P/'records.json').write_text(json.dumps(doc,indent=2)+'\n', encoding="utf-8")

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--record',action='store_true');ap.add_argument('--rebuild',action='store_true');args=ap.parse_args()
    root=next((p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file()),None)
    require(root is not None,'target artifact unavailable')
    target=Target((root/'artifacts/node/115/hl-node').read_bytes())
    if args.record:record(target)
    doc=json.loads((P/'records.json').read_text(encoding="utf-8"));require(doc['target_sha256']==SHA,'record identity')
    for n,h in doc['source_pins'].items():require(digest((P/n).read_bytes())==h,'source pin '+n)
    compiled=(P/'compiled.bin').read_bytes();total=0;results=[]
    if args.rebuild:
        from build import build
        fresh=build()
    for r in doc['records']:
        fde=target.fde(r['start']);require(fde==r['fde'],'FDE drift')
        code=compiled[r['source_offset']:r['source_offset']+fde['length']];body=target.read(r['start'],fde['length'])
        require(digest(code)==r['source_sha256'] and digest(body)==r['target_sha256'],'body pins')
        if args.rebuild:
            token='forward' if r['group']=='handler' else 'respond'
            candidates=[v for n,v in fresh.items() if 'drop_in_place$LT$model..request_future..'+token+'$LT$' in n]
            require(len(candidates)==1 and candidates[0][0]==code,'fresh compiler bytes')
            refs=candidates[0][1]
            for ref in refs:ref['target']=expected(ref['symbol'])
            require(refs==r['refs'],'fresh relocations')

        for ref in r['refs']:require(ref['target']==expected(ref['symbol']),'source reference binding')
        result=compare(code,body,r['refs'],r['start']);require(result==r['result'],'comparison drift')
        total+=controls(code,body,r['refs'],r['start'])
        md=Cs(CS_ARCH_X86,CS_MODE_64);ins=list(md.disasm(body,r['start']))
        require(sum(i.size for i in ins)==len(body),'complete instruction decode')
        boundaries={i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                require(int(i.op_str,16) in boundaries,'internal branch boundary')
        results.append(dict(group=r['group'],start=hex(r['start']),**result))
    # Proven registration vtable ownership; this evidence is an anchor, not a new discovery.
    for slot,va in [(0x6409150,0x16ba380),(0x6409168,0x16b3dd0),(0x64e21a0,0x16bc1a0)]:
        require(target.rela(slot)==va,'ownership/server slot')
    rejected(lambda:Target(target.data[:-1]));total+=1
    print(json.dumps(dict(target_sha256=SHA,comparisons=results,negative_controls=total,captured_execution=False),indent=2))
if __name__=='__main__':main()
