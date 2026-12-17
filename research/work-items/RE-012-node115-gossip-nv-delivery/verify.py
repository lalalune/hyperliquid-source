"""Qualify the delivery, timeout and execution arithmetic paths."""
import hashlib
import json
import struct
import sys
import capstone as cs

from delivery import Delivery, HERE, SHA256, bits, load_image
from scenarios import S, tables, inputs

SLOTS={
    0x64e13a0:0x5cf2150,0x64e0858:0x5cf2d30,0x64e0990:0x1629690,0x64e0008:0x154ce40,
    0x64e0f70:0x15ed960,0x64e0f78:0x162a9a0,0x64e0aa0:0x16290d0,0x64e0ae8:0x5c9b830,
    0x64e0b18:0x150b310,0x64e5020:0x5962620,0x64ebfc8:0x5a81650,0x64ebfd0:0x5a89540,
    0x64df588:0x635a7a0,
}
REF={
    0x5a82d3c:0x5a897e0,0x5a8438a:0x5a897e0,
    0x5a8982e:0x64ebfd0,0x5a895e6:0x5a89646,0x5a895f2:0x5a89685,
    0x5a8961b:0x93ba2b,0x5a89626:0x93ba20,0x5a896d4:0x64e5020,0x5a89724:0x64e5020,
    0x5962655:0x5963650,0x59636cb:0x64df588,0x5963701:0x64df480,
    0x5a89986:0x64e0990,0x5a89add:0x5a89dff,0x5a89b16:0x64ebfc8,0x5a89b92:0x5a89f41,
    0x5a89bc9:0x5a89f2b,0x5a89c05:0x64e0990,0x5a89c17:0x64e0008,0x5a89c75:0x93bab0,
    0x5a89d39:0x44726e,0x5a89d40:0x64b92b8,0x5a89d51:0x64e0b18,0x5a89d98:0x5a2f550,
    0x5a89d9f:0x5a89f1b,0x5a89dfa:0x5a89ac6,0x5a89e6d:0x93bac4,0x5a89edf:0x64e0ae8,
    0x5a2f59e:0x5a2f760,0x5a2f8f0:0x64e13a0,0x5a2f980:0x64e0858,
    0x154ce88:0x64e0f70,0x154cee3:0x64e0f78,0x154cf4f:0x64e0aa0,
    0x5a81681:0x5a81775,0x5a81728:0x433d82,0x5a8172f:0x64b9158,0x5a81743:0x64e0b18,
    0x5a81783:0x93b91a,0x5a817a8:0x64b9140,0x5a817b6:0x4f16620,0x5a81896:0x5a81a88,
    0x5a818ca:0x4facd10,0x5a81902:0x5a81ac5,0x5a819b2:0x5a81bf0,0x5a819e7:0x581b0c0,
    0x5a81b4c:0x44f86a,0x5a81b8e:0x64b9170,0x5a81ba2:0x64e0b18,0x5a81cd6:0x44eac4,
    0x5a81d4d:0x64e0ae8,0x564ae61:0x92aada,0x564af60:0x43f583,
}
DISPLAY={2:0x564af3a,11:0x564ae56}


def read(im,pc,n):
    off=im.offset(pc)
    return im.blob[off:off+n]


def evidence(run):
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    for pc,literal in [(0x93ba20,b'Too many unconfirmed blocks'),(0x93b91a,b'nv_override_fraction'),
                       (0x93bab0,b'nv stream is waiting'),(0x92aada,b'Could not send client block'),
                       (0x43f583,b'#Client block invalid parent round: \xc0\0')]:
        assert read(im,pc,len(literal))==literal,hex(pc)
    for key,dest in DISPLAY.items():
        assert 0x92882c+struct.unpack('<i',read(im,0x92882c+4*key,4))[0]==dest
    locations={}
    for pc,line,col in [(0x64b9140,342,27),(0x64b9158,338,13),(0x64b9170,357,13),(0x64b92b8,386,25)]:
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
        if start in (0x5a89540,0x5a897e0,0x5a81650,0x5a2f550,0x5a2f760):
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
    plain=inputs(n=1)
    fraction=inputs(n=1,settings=(bits(0.1),))
    waiting=inputs(n=1,committed=2000,stop='close',times=(0,60*S))
    for pc,case in [
        (0x5a895e6,plain),(0x5a895f2,plain),(0x5a895fc,inputs(n=1,proof=False)),
        (0x5a89add,plain),(0x5a81681,plain),(0x5a817e3,fraction),(0x5a8180a,fraction),
        (0x5a8181b,fraction),(0x5a8188f,inputs(n=1,committed=1000,stop='close')),
        (0x5a81896,waiting),(0x5a8197a,plain),(0x5a819b2,plain),
        (0x5a89c26,waiting),(0x154cfb4,waiting),
    ]:
        op=ops[pc]
        assert op.mnemonic.startswith(('j','cmov'))
        i=op.bytes.index(15)+1 if op.mnemonic.startswith('cmov') or op.bytes[0]==15 else 0
        byte=op.bytes[i]^1
        before=run.feed(**case)
        run.set_code_patch({pc+i:byte})
        try:
            after=run.feed(**case)
        finally:
            run.set_code_patch({})
        assert before!=after,hex(pc)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    return out


if __name__=='__main__':
    run=Delivery(load_image())
    sizes=tables(run)
    result,ops=evidence(run)
    result.update(counts=sizes,checksums={k:digest((HERE/k).read_bytes())
                  for k in ('bodies.tsv','decisions.tsv')},controls=controls(run,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
