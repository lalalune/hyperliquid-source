"""Export ELF facts and independent negative controls for RE-012."""
from collections import Counter
import hashlib
import json
import struct
import sys

import capstone as cs
from compare import evaluate, node, table, K, V
from auth import Signed, IV
from payload import HERE, SHA256, load_image

sys.path[:0]=[str(HERE.parent/name) for name in
              ('RE-012-node115-gossip-evm-pages','RE-002-node115-std-census')]
from comparison import read, resolve_import

SLOTS={
    0x64df488:0x160bee0,0x64df510:0x160b3a0,0x64df518:0x160bcd0,
    0x64e0ad0:0x1506e40,0x64e0af0:0x1507680,0x64e0ad8:0x1536a90,
    0x64e13d0:0x5d0e4c0,0x64e0bd0:0x2eabce0,0x64e0a98:0x1689420,
}
REF={
    0x4ec732a:0x50da0e0,0x50d9ae6:0x50da0e0,0x50da162:0x50a3d90,
    0x50da18b:0x64df488,0x50da1a8:0x457ae0,0x50da1b4:0x457af0,
    0x50da237:0x64df510,0x50da24d:0x64df518,0x50da29e:0x64e0ad0,
    0x50da2c0:0x64e0af0,0x50da3d7:0x64b0998,0x50da3f6:0x4d51ec0,
    0x50da558:0x64e0a98,0x50da57f:0x43376d,0x50da5ef:0x935f9b,
    0x50da628:0x91c2d9,0x50da63e:0x91c2ef,0x50a3dbd:0x919cb8,
    0x50a3e79:0x50fbd50,0x50a3ead:0x50a3510,0x50a3f77:0x50a3510,
    0x50a401f:0x50a3510,0x50a41ca:0x50fc010,0x50a4243:0x64e13d0,
    0x4d51f31:0x4e26cc0,0x4d51f3f:0x4e253d0,0x4e26f2b:0x57d3a40,
    0x57d3a7e:0x64b0a28,0x57d3a93:0x4e2a0f0,0x4e2a252:0x57c3d80,
    0x57c3fc2:0x64aa878,0x57c3fdc:0x4d518c0,0x4d51931:0x4e28be0,
    0x4d5193f:0x4e249e0,0x4e28e6e:0x4dab700,0x4e28f5c:0x4d444c0,
    0x4dab790:0x4e284c0,0x4dab79e:0x4e25300,0x4e28563:0x59853c0,
    0x4e25335:0x59be8f0,0x59854d2:0x4ed3cb0,0x5985578:0x4d51720,
    0x4ed3db3:0x4ef71b0,0x4d5175a:0x4ef71b0,0x4ef7237:0x64e0bd0,
    0x59856d4:0x9385ec,0x59beada:0x9385ec,
}
NAMES={
    0x64b0998:['hyperliquid_index','c'],
    0x64b0a28:['NodeMetadata','VisorMetadata','HotfixMetadata','NodeArtifact',
               'PublisherBinaryMetadata'],
    0x64aa878:['vts','hf','oqf'],
}


def evidence(run):
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    assert read(im,0x457ae0,32)==IV
    assert read(im,0x91c2d9,44)==b'invalid signatures (a)invalid signatures (b)'
    assert read(im,0x935f9b,15)==b'invalid content'
    assert read(im,0x9385ec,13)==b'duplicate key'
    assert read(im,0x43376d,23)==b'\x0finvalid index: \xc0\x04 != \xc0'
    imports={0x64df750:'memset',0x64df9f8:'bcmp'}
    for slot,name in imports.items():
        assert resolve_import(im,slot,'.rela.dyn',6)==name
    strings={}
    for base,items in NAMES.items():
        for i,name in enumerate(items):
            slot=base+16*i
            n,=struct.unpack('<Q',read(im,slot+8,8))
            assert read(im,rel[slot],n)==name.encode()
            strings[hex(slot)]=[hex(rel[slot]),n,name]
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    reached=run.machine.seen.copy()
    chosen=set(REF)
    ops,fdes={},{}
    for start in sorted({im.fde(pc)[0] for pc in chosen|reached}):
        _,end=im.exact_fde(start)
        body=read(im,start,end-start)
        decoded=list(md.disasm(body,start))
        assert sum(op.size for op in decoded)==len(body),hex(start)
        hits=[op for op in decoded if op.address in reached]
        for op in hits:
            assert run.machine.cache[op.address].size==op.size,hex(op.address)
        ops.update((op.address,op) for op in decoded)
        fdes[hex(start)]=dict(end=hex(end),file=im.offset(start),instructions=len(decoded),
            visited=len(hits),sha256=hashlib.sha256(body).hexdigest())
        if start in (0x50da0e0,0x50a3d90,0x4e28be0,0x4ef71b0,0x2eabce0,
                     0x59853c0,0x59be8f0,0x4ed3cb0,0x1689420,0x5d0e4c0):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        dest=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert dest==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        fields=strings,slots={hex(k):hex(v) for k,v in SLOTS.items()},
        imports={hex(k):v for k,v in imports.items()},
        instructions={hex(a):[ops[a].bytes.hex(),ops[a].mnemonic+' '+ops[a].op_str,a in reached]
                      for a in sorted(chosen)},
        steps=run.machine.steps,visited=len(reached)),ops


def controls(run,ops):
    out={}
    def control(pc,probe,kind='branch',delta=1,offset=0):
        op=ops[pc]
        i=op.imm_offset+offset if kind=='literal' else int(op.bytes[0]==0x0f)
        byte=op.bytes[i]^delta
        before=probe()
        run.set_code_patch({pc+i:byte})
        try:
            after=probe()
        finally:
            run.set_code_patch({})
        assert before!=after,(hex(pc),before,after)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)

    def probe(expected=32,value=None):
        if value is None:
            value=node({'hf':0.5,'vts':{K:V},'oqf':0.75})
        return evaluate(run,(2,value,[1,2],[11],expected))
    for pc in (0x50da2a6,0x50da2cd,0x50da450):
        control(pc,probe)
    for pc in (0x50da4e6,0x50da4fb):
        control(pc,lambda:probe(33))
    for pc in (0x4e28dd0,0x4e28da0,0x4e28db8,0x4ef71ba):
        control(pc,probe,'literal')
    control(0x2eabcfe,lambda:probe(value=node({'vts':{K:'\t'+'0'*39},'hf':0.5})),
            'literal',2,1)
    def serialized():
        run.check(2,{'x':True,'y':32},[],[],None)
        return [run.raw.decode(),run.digest.hex()]
    for pc in (0x50a3f1d,0x50a3fb3,0x50a3ff2,0x50a3ef1):
        control(pc,serialized,'literal')
    return out


if __name__=='__main__':
    run=Signed(load_image(),sys.argv[1])
    data=table(run)
    assert (HERE/'cases.tsv').read_bytes()==data.encode()
    result,ops=evidence(run)
    answers=[line.split('\t')[-1] for line in data.splitlines()[1:]]
    counts=Counter('accepted' if '|' in s else 'index' if s.startswith('invalid index: ') else s
                   for s in answers)
    result.update(cases=len(answers),outcomes=dict(counts),digests=len(run.hashes_by_input),
        case_sha256=hashlib.sha256(data.encode()).hexdigest(),controls=controls(run,ops))
    path=HERE/'records.json'
    doc=(json.dumps(result,indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[2:]==['--write']:
        path.write_bytes(doc)
    assert path.read_bytes()==doc
    print(SHA256,result['cases'],'cases',result['digests'],'distinct inputs',
          result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')
    print(result['outcomes'])

