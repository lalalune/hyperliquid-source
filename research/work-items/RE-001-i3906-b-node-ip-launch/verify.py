#!/usr/bin/env python3
"""Static launch/future closure for node #115. Never executes captured code."""
import hashlib
import json
from pathlib import Path
import struct
import sys
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5a7e360, 0x5a7e539

def require(ok,message):
    if not ok: raise ValueError(message)

def at(image,address,size):
    s=next(s for s in sections(image) if s['address']<=address and address+size<=s['address']+s['size'])
    offset=address-s['address']+s['offset']
    return image[offset:offset+size]

def relocations(image):
    sec=next(s for s in sections(image) if s['name']=='.rela.dyn')
    out={}
    for a,info,addend in struct.iter_unpack('<QQq',image[sec['offset']:sec['offset']+sec['size']]):
        if info&0xffffffff==8:
            require(a not in out,'duplicate RELATIVE slot '+hex(a));out[a]=addend
    return out

def analyze(image):
    fdes={f['start']:f for f in eh_frame_records(image)[1]}
    require(fdes[START]['end']==END,'launch extent')
    rel=relocations(image)
    require(at(image,0x93b78b,15)==b'node_ip_updater','task name')
    require(rel[0x64b8fa0]==0x5a3be70 and rel[0x64b8fb8]==0x5a7e540,'future vtable destinations')
    require(struct.unpack('<QQ',at(image,0x64b8fa8,16))==(320,8),'future layout')
    witnesses={
      0x5a7e36c:'4c8bb7b0000000', # first Arc field
      0x5a7e385:'4c8bbfc0000000', # second Arc field
      0x5a7e39b:'48837b2000',     # optional input discriminant
      0x5a7e3d1:'4881c360010000', # captured 20-byte input
      0x5a7e426:'bf40010000',     # allocation size
      0x5a7e45d:'4c8d053caba300', # future vtable
      0x5a7e464:'be0f000000',     # name length
      0x5a7e469:'ba01000000',     # spawn selector
      0x5a7e456:'488d3d2ed3ebfa', # name reference
    }
    for pc,raw in witnesses.items():require(at(image,pc,len(bytes.fromhex(raw)))==bytes.fromhex(raw),'instruction witness')
    edges=[]
    for pc,dest in [(0x5a7e3b8,0x521b4d0),(0x5a7e471,0x15d6730),(0x5a7e4e4,0x15dacd0),(0x5a7e526,0x5a3be70),(0x5a7e52e,0x63f0a50)]:
        code=at(image,pc,5)
        require(code[0]==0xe8 and pc+5+struct.unpack('<i',code[1:])[0]==dest,'direct call destination')
        edges.append(dict(pc=hex(pc),destination=hex(dest)))
    ranges=[]
    for start in [START,0x5a3be70,0x5a7e540]:
        f=fdes[start];body=at(image,start,f['end']-start)
        ranges.append(dict(start=hex(start),end=hex(f['end']),fde=hex(f['fde']),lsda=f['lsda'],sha256=hashlib.sha256(body).hexdigest()))
    return dict(target_sha256=SHA,component='foundation',task='RE-001 / #3906 / #11390',
                task_name='node_ip_updater',future_size=320,future_align=8,
                vtable=dict(address='0x64b8fa0',drop='0x5a3be70',poll='0x5a7e540'),
                ranges=ranges,direct_calls=edges,instruction_witnesses={hex(k):v for k,v in witnesses.items()},
                claim='static observation; task ownership and poll semantics remain open',
                new_windows=0,identity=False,captured_execution=False)

def replay(image):
    require(len(image)==105896032 and hashlib.sha256(image).hexdigest()==SHA,'target digest')
    return analyze(image)

if __name__=='__main__':
    result=replay((ROOT/'artifacts/node/115/hl-node').read_bytes())
    if '--write' in sys.argv:(HERE/'records.json').write_text(json.dumps(result,indent=2)+'\n')
    else:require(result==json.loads((HERE/'records.json').read_text()),'record drift')
    print(json.dumps(result,indent=2))
