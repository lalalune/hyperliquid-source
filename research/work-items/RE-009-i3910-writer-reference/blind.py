"""Predict the reference operand sets with all seven windows withheld together."""
from pathlib import Path
import copy
import hashlib
import json
import struct
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=Path.cwd()
SOURCE=ROOT/'research/work-items/RE-009-i3910-storage-reference-check'
sys.path.insert(0,str(SOURCE))
import verify
import refs

require=refs.require
select={'forward','row-writes','router-callers','lookup-writer'}
baseline=[r for r in json.loads((SOURCE.parent / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_text()) if r['harness'] in select]
spans={int(r['start'],16): (r['bytes'],[f['offset'] for f in r['fields']]) for r in baseline}
require((len(spans), sum(n for n,_ in spans.values()),sum(len(m) for _,m in spans.values()))==(7,4901,115),'baseline extent')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def blind(elf,fill=0xcc):
    """No measured calls, jumps, constants or GOT slots are read from target text."""
    view=copy.copy(elf)
    raw=bytearray(elf.data)
    text=elf.secs['.text']
    for start,(size,offsets) in spans.items():
        at=text['offset']+start-text['address']
        for off in offsets:
            raw[at+off:at+off+4]=bytes([fill])*4
    view.data=bytes(raw)
    del raw
    measured=[(a,a+n) for a,(n,_) in spans.items()]
    # The FDE identity lookup sees only opcodes and non-relocated bytes.
    # The displacement, calls and witness lookups see no measured text.
    node=refs.placer.Node(view,measured)
    for a,(n,offsets) in spans.items():
        for off in offsets:
            require(node.target.body(a+off,4)==bytes([fill])*4, 'FDE operand leaked')
            require(node.displacement(a+off)==-858993460,'field leaked')
    return node


def projections(folder,node,library):
    """Predict operand destinations P + 4 + d for every compiler relocation."""
    paths=sorted(p for p in sorted(folder.rglob('*.o')) if 'no-opt' not in p.name)
    groups={(p.parent,p.name.split('.')[0]) for p in paths}
    require(len(groups)==1,'one build per folder')
    blobs=[p.read_bytes() for p in paths]
    require(all(b[:4]==b'\x7fELF' and struct.unpack_from('<HH',b,16)==(1,62) for b in blobs),'ET_REL x86-64')
    build=refs.placer.Build(blobs,library)
    engine=refs.deep.Placer(node,build)
    for obj in build.objects:
        for names,sec,offset,n in obj.functions():
            for a,(size,offsets) in spans.items():
                if n!=size:continue
                body,fields=obj.body(sec,offset,n)
                if [i for i,w in fields]!=offsets or any(w!=4 for i,w in fields):continue
                if not refs.uc.same_code(body,fields,node.target.body(a,n)):continue
                engine.home=(obj,sec,offset,a)
                products=[]
                for at,(kind,index,add) in sorted(obj.relocations(sec).items()):
                    if not offset<=at<offset+n:continue
                    possible=sorted(engine.values(obj,kind,index,add))
                    products.append(dict(offset=at-offset,kind=kind,candidates=[hex(x+4) for x in possible]))
                require([s['offset'] for s in products]==offsets,'field order')
                yield dict(start=hex(a),symbol=refs.plain(sorted(names)[0]),compiler=body.hex(),fields=products)
