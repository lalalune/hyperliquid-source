#!/usr/bin/env python3
"""Static, offline verification; never executes the captured ELF. MIT."""
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIELDS = {0x43cbb90: (0x7ca6be, b'excessBlobGas'),
          0x43cc450: (0x7ca697, b'baseFeePerGas')}

def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok, message):
    if not ok: raise ValueError(message)
def reject(fn):
    try: fn()
    except ValueError: return 1
    raise AssertionError('corruption accepted')
def compare(a, b, masks):
    require(len(a) == len(b), 'extent')
    require(all(x == y or i in masks for i, (x, y) in enumerate(zip(a,b))), 'body')
def destination(body, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', body, offset)[0]
def reference(body, start, offset, expected):
    require(destination(body, start, offset) == expected, 'reference')
def bounds(fdes, start, end): require((start,end) in fdes, 'FDE extent')

def main():
    spec = json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for name, digest in spec['pins'].items():
        require(sha((ROOT/name).read_bytes()) == digest, 'input pin: '+name)
    blob = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(blob) == DIGEST, 'target digest')
    elf = ELFFile(io.BytesIO(blob))
    sections = list(elf.iter_sections())
    def read(va, size):
        for sec in sections:
            if sec['sh_type'] != 'SHT_NOBITS' and sec['sh_addr'] <= va and va+size <= sec['sh_addr']+sec['sh_size']:
                off=sec['sh_offset']+va-sec['sh_addr']
                return blob[off:off+size], off
        raise ValueError('unmapped range')
    fdes={(x['initial_location'],x['initial_location']+x['address_range'])
          for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
    text=elf.get_section_by_name('.text')
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    records=[]; controls=0
    for row in spec['rows']:
        start,end=row['start'],row['end']; size=end-start
        bounds(fdes,start,end)
        require(text['sh_addr']<=start<end<=text['sh_addr']+text['sh_size'],'text')
        target,off=read(start,size)
        s=row['source']; source=(ROOT/s['path']).read_bytes()[s['offset']:s['offset']+size]
        require(sha(source)==s['body_sha256'],'source hash')
        require(sha(target)==row['target_body_sha256'],'target body hash')
        masks=set()
        for rel in row['resolved_relocations']:
            require(rel.get('width',4)==4,'mask width')
            masks.update(range(rel['offset'],rel['offset']+4))
        compare(source,target,masks)
        ins=list(md.disasm(target,start))
        require(sum(i.size for i in ins)==size,'complete decode')
        for i in range(size):
            if i not in masks:
                changed=bytearray(target);changed[i]^=1
                controls+=reject(lambda:compare(source,changed,masks))
        controls+=reject(lambda:compare(source,target[:-1],masks))
        controls+=reject(lambda:bounds(fdes,start+1,end))
        controls+=reject(lambda:bounds(fdes,start,end-1))
        refs=[]
        if start in FIELDS:
            va,literal=FIELDS[start]
            for operand,expected,opcode,at in [(20,va,b'\x48\x8d\x35',17),(36,0x41c6110,b'\xe8',35),(61,0x3d3ee70,b'\xe9',60)]:
                require(any(i.address==start+at for i in ins),'instruction boundary')
                require(target[at:at+len(opcode)]==opcode,'opcode')
                reference(target,start,operand,expected)
                changed=bytearray(target);changed[operand]^=1
                compare(source,changed,masks) # demonstrates mask-only false acceptance
                controls+=reject(lambda:reference(changed,start,operand,expected))
                refs.append({'operand_offset':operand,'destination':hex(expected)})
            length=struct.unpack_from('<I',target,25)[0]
            require(target[24]==0xba and length==len(literal),'field length')
            value,fo=read(va,length)
            require(value==literal,'field bytes')
            for changed in [value[:-1],bytes([value[0]^1])+value[1:],value+b'X']:
                controls+=reject(lambda:require(changed==literal,'field bytes'))
            refs.append({'literal':value.decode(),'length':length,'file_offset':fo})
        records.append({'start':hex(start),'end':hex(end),'file_offset':off,
            'source_sha256':sha(source),'target_sha256':sha(target),
            'raw_equal':source==target,'raw_equal_bytes':sum(a==b for a,b in zip(source,target)),
            'masked_bytes':len(masks),'differences':[i for i,(a,b) in enumerate(zip(source,target)) if a!=b],
            'source_hex':source.hex(),'target_hex':target.hex(),'references':refs,
            'disassembly':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins]})
    result={'target_sha256':DIGEST,'records':records,'corruption_controls':controls,
            'full_bodies':len(records),'new_coverage':0}
    if '--record' in __import__('sys').argv:
        (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: require(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'record drift')
    print(json.dumps({'full_bodies':len(records),'corruption_controls':controls,'field_references':6,'new_coverage':0}))
if __name__=='__main__': main()
