"""Bind the verified JSON cache writer and reader to node #115."""
import hashlib
import json
import sys

import capstone as cs
from roundtrip import tables
from cache import Cache, HERE, SHA256, load_image
from inputs import dump, packet
sys.path[:0]=[str(HERE.parent/p) for p in ('RE-012-node115-gossip-evm-pages',
                                         'RE-002-node115-std-census')]
from comparison import read

SLOTS={
    0x64e0028:0x15020f0,0x64e09e8:0x15024a0,0x64e0948:0x1500c10,0x64e0950:0x1500d20,
    0x64e09b8:0x5ca4d50,0x64e09c0:0x5ca4940,0x64e0938:0x5cab560,
}
REF={
    0x5942c2f:0x50de520,0x4e4cec6:0x50de520,0x4ec727a:0x50db530,0x4ec732a:0x50da0e0,
    0x50db549:0x64e0948,0x50db55f:0x64e0950,0x50db62d:0x64e0938,0x50db690:0x91c30a,
    0x50db69c:0x159fca0,0x50db6b4:0x64e09b8,0x50db6f8:0x64e09c0,0x50db75e:0x5258780,
    0x50de5b7:0x64e0938,0x50de624:0x159fca0,0x50de667:0x50da6c0,0x50de6cd:0x91b3c4,
    0x50de70e:0x91c305,0x50de71f:0x510d230,0x50de766:0x50a44d0,0x50de76f:0x91c308,
    0x50de780:0x510d230,0x50de7c5:0x50472b0,0x50de7da:0x91c309,0x50de7eb:0x510d230,
    0x50de834:0x50472b0,0x50de949:0x64e0028,0x50de963:0x64e09e8,
    0x504741f:0x53d7610,0x53d7664:0x92469b,0x53d7676:0x50995f0,0x53d7692:0x92466c,
    0x53d76a1:0x50995f0,0x53d76bd:0x9247d2,0x53d76cf:0x5091bf0,0x50995ff:0x510d230,
    0x509969b:0x4e1c360,
}
LITERALS={
    0x91b3c4:b'  ',0x91c305:b'hvsabrmp',0x92469b:b'r',0x92466c:b's',0x9247d2:b'v',
}


def evidence(run):
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    for pc,literal in LITERALS.items():
        assert read(im,pc,len(literal))==literal,hex(pc)
    loc=im.location(0x649dcb0,rel)
    assert loc==('node/src/artifact.rs',77,31)
    locations={'0x649dcb0':loc}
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
        if start in (0x50db530,0x50de520,0x53d7610,0x50995f0,0x50472b0):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,slots={hex(k):hex(v) for k,v in SLOTS.items()},
        instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in reached]
                      for pc in sorted(chosen)},
        steps=sum(m.steps for m in machines),visited=len(reached)),ops



def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def controls(run,ops):
    base=dump(packet())
    assert run.save(base).startswith('32|')
    saved=run.saved
    out={}
    for pc in [0x50de6cd,0x50de6f6,0x50de70e,0x50de750,0x50de76f,0x50de7b1,0x50de7da,
               0x50de81c,0x50de880,0x50de915,0x53d7664,0x53d7692,0x53d76bd,0x50db567]:
        op=ops[pc]
        i=op.disp_offset if 'rip' in op.op_str else op.imm_offset
        if pc==0x50db567:
            i=0
        byte=op.bytes[i]^1
        run.set_code_patch({pc+i:byte})
        try:
            if pc==0x50db567:
                outcome=run.load(saved)
                assert outcome=='cache' and run.io==['exists']
                obs=dict(before=32,after=outcome)
            else:
                assert run.save(base).startswith('32|')
                changed=run.saved
                assert len(changed)==len(saved) and changed!=saved,hex(pc)
                diff=next(j for j,x in enumerate(changed) if x!=saved[j])
                obs=dict(before=digest(saved),after=digest(changed),
                         first_offset=diff,original=saved[diff],changed=changed[diff])
            out[hex(pc)]=dict(offset=i,byte=byte,**obs)
        finally:
            run.set_code_patch({})
    return out


def failures(run):
    base=dump(packet())
    out={}
    for fault,trace in [('directory',['directory']),('write',['directory','write'])]:
        assert run.save(base,fault).startswith('32|') and run.io==trace
        out[fault]=run.io
    saved=run.saved
    for fault,trace in [('missing',['exists']),('read',['exists','read'])]:
        assert run.load(saved,fault)=='cache' and run.io==trace
        out[fault]=run.io
    return out


if __name__=='__main__':
    r=Cache(load_image(),sys.argv[1])
    sizes=tables(r,False)
    faults=failures(r)
    result,ops=evidence(r)
    result.update(counts=sizes,failures=faults,
        checksums={k:digest((HERE/(k+'.tsv')).read_bytes()) for k in sizes},
        controls=controls(r,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[2:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
