"""Bind the retained client checks to exact FDEs and changed branches."""
import hashlib
import json
import struct
import sys

import capstone as cs
from cases import table
from rows import HERE, batch, DOMAIN
from runner import Batch, SHA256, load_image

SLOTS={
    0x64e64b0:0x595e5c0,0x64e64c0:0x59d6b80,0x64e0ad8:0x1536a90,0x64e0148:0x5cda910,
    0x64e0150:0x5cdad40,0x64ebfc8:0x5a81650,0x64e4f98:0x5a8d7c0,0x64e4fa0:0x5a8b3e0,
}
REF={
    0x5a89b16:0x64ebfc8,0x5a817a8:0x64b9140,0x5a818ca:0x4facd10,0x5a81b4c:0x44f86a,
    0x5a81b8e:0x64b9170,0x4facdd8:0x5b2b500,0x4face6f:0x57e8d40,0x4fad00c:0x5b2b500,
    0x4fad09c:0x57e8d40,0x4fad121:0x59d3250,0x4fad198:0x59d3250,0x4fad1a2:0x5b4f800,
    0x5b2b529:0x4fadcc0,0x4faddcf:0x57e8970,0x4fadee9:0x64e0148,0x4fadefa:0x64df508,
    0x4fadf0d:0x64e0150,0x4fae0ae:0x57e8d40,0x4fae0f1:0x4fae100,
    0x4fae125:0x57e8970,0x4fae140:0x595fd20,0x4fae207:0x57e8d40,0x4fae260:0x57e8d40,
    0x595fe9b:0x595f880,0x57e89c2:0x64e64b0,0x57e8b46:0x57e8d40,0x57e8b56:0x64e0ad8,
    0x57e8bbd:0x64e64c0,0x57e8d70:0x936320,0x57e8d7b:0x936313,0x57e8da3:0x5823db0,
}
DISPLAY={
    21:0x5aa8c69,22:0x5aa8e0d,23:0x5aa8f24,24:0x5aa8abc,25:0x5aa8a9f,
    26:0x5aa9024,27:0x5aa880d,29:0x5aa8faf,30:0x5aa8d4c,31:0x5aa8bbb,
}


def read(im,pc,n):
    off=im.offset(pc)
    return im.blob[off:off+n]


def evidence(run):
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    assert read(im,0x936313,29)==DOMAIN[:-1]
    assert read(im,0x44f86a,38)==b'%failed to verify client block batch: '
    for key,dest in DISPLAY.items():
        assert 0x939df0+struct.unpack('<i',read(im,0x939df0+4*key,4))[0]==dest
    locations={}
    for pc,line,col in [(0x64b9140,342,27),(0x64b9158,338,13),(0x64b9170,357,13)]:
        loc=im.location(pc,rel)
        assert loc==('node/src/nv_stream.rs',line,col)
        locations[hex(pc)]=loc
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    machines=[run.machine]
    reached=set.union(*(m.seen for m in machines))
    ops,fdes={},{}
    chosen=set(REF)
    for start in sorted({im.fde(pc)[0] for pc in chosen|reached}):
        _,end=im.exact_fde(start)
        blob=read(im,start,end-start)
        decoded=list(md.disasm(blob,start))
        assert sum(op.size for op in decoded)==len(blob),hex(start)
        hits=[op for op in decoded if op.address in reached]
        for op in hits:
            for m in machines:
                if op.address in m.seen:
                    assert m.cache[op.address].size==op.size
        ops.update((op.address,op) for op in decoded)
        fdes[hex(start)]=dict(end=hex(end),file=im.offset(start),instructions=len(decoded),
            visited=len(hits),sha256=hashlib.sha256(blob).hexdigest())
        if start in (0x4facd10,0x5b2b500,0x4fadcc0,0x4fae100,0x57e8970,0x595fd20):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,display={str(k):hex(v) for k,v in DISPLAY.items()},
        slots={hex(k):hex(v) for k,v in SLOTS.items()},
        instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in reached]
                      for pc in sorted(chosen)},
        steps=sum(m.steps for m in machines),visited=len(reached)),ops



def digest(blob):
    return hashlib.sha256(blob).hexdigest()



def controls(run,ops):
    out={}
    rows=batch()
    for pc in (0x4fadcf9,0x4fadd2b,0x4fadd35,0x4fadd64,0x57e8b98,0x4fadf45,0x4fadfdc,
               0x4fae042,0x4fae069,0x4fae074,0x595fe8c,0x4fae1a7,0x4fae23f,0x4fae29a):
        op=ops[pc]
        assert op.mnemonic in ('je','jne','jae')
        i=int(op.bytes[0]==15)
        byte=op.bytes[i]^1
        before=run.check(rows)
        run.set_code_patch({pc+i:byte})
        try:
            after=run.check(rows)
        finally:
            run.set_code_patch({})
        assert before[0]==46 and after[0]!=46,hex(pc)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    return out


if __name__=='__main__':
    run=Batch(load_image())
    sizes=table(run)
    result,ops=evidence(run)
    result.update(counts=sizes,cases_sha256=digest((HERE/'cases.tsv').read_bytes()),
                  controls=controls(run,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
