"""Pin the #115 producer, consumer and reached transaction helpers."""
import hashlib
import json
import struct
import sys
import capstone as cs

from consumer import Session, HERE, SHA256, load_image, block_body
from inputs import sample, produce, tx, tables

SLOTS={
    0x64e0520:0x5cf3b90,0x64e1358:0x5ce94c0,0x64e0f70:0x15ed960,0x64df598:0x6355900,
    0x64e0148:0x5cda910,0x64e0150:0x5cdad40,0x64ecb70:0x5cda380,
    0x64e80e0:0x5a5d41d,0x64ebb78:0x4fad710,0x64df6e8:0x141e3a0,
}
REF={
    0x5a80918:10000000,0x5a8095e:0x459b70,0x5a80a26:0x64e0f70,
    0x5a80cb9:0x5ab4390,0x5a80cd6:0x5a80d2b,0x5a80cf5:0x64e1358,
    0x5ab4c02:0x5ab4d9d,0x5ab4cce:0x445e7d,0x5ab4cf2:0x93c5c4,
    0x5ab4d52:0x449e2b,0x5ab4d69:0x64df6e8,
    0x5a80de7:0x5860bb0,0x5860bfc:0x4e49490,0x4e494a6:0x4e49537,0x4e49570:0x4eff5f0,
    0x4eff60c:0x5821150,0x4eff624:0x4eff6d0,0x4eff62d:0x4eff748,
    0x4eff642:0x5824b60,0x4eff692:0,0x4eff6db:0x4fb7760,0x4eff74e:0x919611,
    0x4eff761:0x451270,0x4eff82f:0x4e052f0,0x5824b79:0x5821250,
    0x5824b99:0x5824ba8,0x5824ba6:0x5824bd4,0x5824bdb:0x5824be2,
    0x5a80df4:0x5a80f35,0x5a80ede:0x5963aa0,0x5a80eeb:0x5a80fe1,
    0x5a860fa:0,0x5a86105:0x5a8614d,0x5a86194:100000,0x5a8619f:0x64b91f8,
    0x5a861ae:1000,0x5a861b3:0x5964590,0x5a8729e:0x5a8869d,0x5a872db:0x5a8748b,
    0x5a874c0:0x5a88aff,0x5a874cd:0x5a88aff,0x5a88b06:0x64b9210,
    0x5a88b19:0x64e80e0,0x5a87666:0x5a87a52,0x5a87a64:0x64ebb78,
    0x4fad729:0x4fad74b,0x4fad7ff:0x4fad964,0x4fad9e5:0x57f5ee0,
    0x4fad9ec:0x4fadae4,0x4fad9fa:0x4fadae4,0x5a8438a:0x5a897e0,
    0x5a88764:0x64e0148,0x5a88798:0x64e0150,0x5cda937:0x64ecb70,
    0x5cda9d3:0x64ecb70,0x5cdae14:0x64ecb70,0x5cdae79:0x64ecb70,
    0x5a887d0:0x5a88954,0x5a88965:0x64b9240,0x5a88977:0x57e69b0,
    0x57e69f1:0x4dccbc0,0x4dcccb8:0x57f5ee0,0x4dcccc2:63,0x4dcccc7:0x4dccd15,
    0x4dccd01:0x515a590,0x57e6a65:0x51f01c0,0x57e6adc:0x57e6cb7,
    0x57e6b5f:0x4ddd570,0x57e6bb5:0x57eac90,0x57e6c1a:0x57e6cb7,0x57e6c9b:0x4ddd570,
    0x5a88999:0x5a88a35,0x5a889db:0x581b0c0,0x5a88a27:0x5a87d03,
    0x5a88a5d:0x5a516f0,0x5a88a68:0x5a87d03,0x5a87d39:0x64b9570,
    0x5a87d40:0x64e0520,0x5a87d4f:0x5a888ba,
}

def read(im,pc,n):
    off=im.offset(pc)
    return im.blob[off:off+n]


def evidence(run):
    im=run.image
    rel=im.relative()
    for k,v in SLOTS.items():
        assert rel[k]==v,(hex(k),hex(rel[k]))
    for pc,literal in [(0x919611,b'ClientBlockWireOrTx'),(0x938666,b'BlockParent'),
                       (0x917411,b'core::option::Option<node::consensus::client_block::CommitProof>'),
                       (0x917451,b'core::option::Option<node::consensus::types::Qc>'),
                       (0x9174b5,b'core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>'),
                       (0x448063,b'\x12invalid time secs=\xc0\x07 nsecs=\xc0\0'),
                       (0x93c5c4,b'tcp::read_bytes over limit'),
                       (0x4450ac,b'\x12Gossip RPC error: \xc0\0'),
                       (0x445e7d,b'\xc0\x0b @@ [desc: \xc0\x0a] @ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0'),
                       (0x449e2b,b'\xc0\x0a @@ [len: \xc0\x0e] @ [max_len: \xc0\x01]\0')]:
        assert read(im,pc,len(literal))==literal,hex(pc)
    assert read(im,0x459b70,8)==struct.pack('<d',20)
    assert read(im,0x451270,16)==struct.pack('<4I',0,0,0,1)
    locations={}
    for pc,suffix,line,col in [(0x64b91f8,'node/src/nv_stream.rs',199,44),
                               (0x64b9240,'node/src/nv_stream.rs',225,47),
                               (0x64b9210,'node/src/nv_stream.rs',237,37),
                               (0x64b9570,'tokio/src/task/yield_now.rs',55,9)]:
        loc=im.location(pc,rel)
        assert loc[0].endswith(suffix) and loc[1:]==(line,col)
        locations[hex(pc)]=loc
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    machines=[run.machine]
    reached=set.union(*(m.seen for m in machines))
    ops,fdes={},{}
    chosen=set(REF)|reached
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
        if start in (0x4eff5f0,0x5824b60,0x57e69b0):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,
        slots={hex(k):hex(v) for k,v in SLOTS.items()},
        instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in reached]
                      for pc in sorted(chosen)},
        steps=sum(m.steps for m in machines),visited=len(reached)),ops



def digest(blob):
    return hashlib.sha256(blob).hexdigest()




def fifo(run):
    out={}
    case=sample()
    a,b=case['blobs']
    for n in range(6):
        result=run.observe(**dict(case,blobs=[a,b,a,b'c',b'd',b],limit=n))
        out[str(n)]=[result[0],result[3]]
    return out


def controls(run,ops):
    out={}
    plain=sample()
    a,b=plain['blobs']
    for pc,case in [
        (0x4eff624,block_body(plain['row'])),(0x4eff62d,tx(a)),
        (0x5824ba6,tx(a)),(0x5824bdb,tx(b)),
        (0x5a872db,plain),(0x5a8749d,sample(kind=2)),
        (0x5a874c0,plain),(0x5a874cd,plain),(0x5a87666,plain),
        (0x4fad729,dict(plain,explicit=True,blobs=[])),
        (0x4fad9ec,plain),(0x4fad9fa,plain),
        (0x57e6c1a,dict(plain,limit=1)),(0x57e6adc,dict(plain,blobs=[a,b,a],limit=2)),
    ]:
        def check():
            return produce(run,case) if isinstance(case,bytes) else run.observe(**case)[:4]
        op=ops[pc]
        assert op.mnemonic.startswith(('j','cmov'))
        i=op.bytes.index(15)+1 if op.mnemonic.startswith('cmov') or op.bytes[0]==15 else 0
        byte=op.bytes[i]^1
        before=check()
        run.set_code_patch({pc+i:byte})
        try:
            after=check()
        finally:
            run.set_code_patch({})
        assert before!=after,hex(pc)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    return out


if __name__=='__main__':
    run=Session(load_image())
    sizes=tables(run)
    reduced=fifo(run)
    result,ops=evidence(run)
    result.update(counts=sizes,reduced_limits=reduced,checksums={k:digest((HERE/k).read_bytes())
                  for k in ('bodies.tsv','decisions.tsv','prefix.tsv')},controls=controls(run,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
