"""Preserve retry, startup fallback, cache write and poll observations."""
import hashlib
import json
import struct
import sys
from collections import Counter

import capstone as cs
from inputs import tables, MAX
from retry import HERE, SHA256, Retry, load_image
from lifecycle import Lifecycle
sys.path[:0]=[str(HERE.parent/p) for p in ('RE-012-node115-gossip-evm-pages',
                                         'RE-002-node115-std-census')]
from comparison import read, resolve_import

SLOTS={
    0x64e1378:0x15880c0,0x64e0ed0:0x1535e50,0x64e0960:0x1536720,
    0x64e0ee0:0x5c94cb0,0x64e0ee8:0x5c94bb0,0x64e0ef0:0x5c98260,
    0x64e0f70:0x15ed960,0x64dfca8:0x16815e0,0x64df6a0:0x1680c30,
    0x64df6e8:0x141e3a0,0x64e0b18:0x150b310,
}
REF={
    0x4ec7256:0x59429e0,0x4ec732a:0x50da0e0,0x4ec73fa:0x43be7f,0x4ec7468:0x64e0ae8,
    0x4ec7490:0x9188e2,0x4ec749e:0x64e1378,0x4ec74d5:0x439f00,
    0x4ec7509:0x50d96c0,0x4ec77c6:0x649dbf8,0x4ec77d9:0x5942c00,
    0x4ec75bb:0x567c260,0x4ec76c3:0x64e1750,
    0x5942c17:0x59429e0,0x5942c2f:0x50de520,0x5942c7e:0x64df6a0,
    0x5942a7f:0x459f60,0x5942aaf:0x43d024,0x5942ae9:0x44f615,0x50db75e:0x5258780,
    0x4e4cc10:0x64e1378,0x4e4cc5c:0x434d8b,0x4e4ccaa:0x64e0b18,0x4e4cd12:0x439f00,
    0x4e4cd38:0x50d96c0,0x4e4cd8e:0x433c99,0x4e4ce02:0x64e0b18,0x4e4cea2:0x59429e0,
    0x4e4cec6:0x50de520,0x4e4d2cf:0x4f23720,0x4e4d2e0:0x4593d0,
    0x4e4d2e8:0x64e0f70,0x4e4d405:0x64df6a0,
    0x15880fc:0x433785,0x158826d:0x4305a3,0x15882a6:0x64e0ed0,
    0x1588400:0x14ccb10,0x50d99c3:0x64e0ed0,
    0x1535e5f:0x466aa8,0x1535e6c:0x1561bb0,0x1561c3f:0x64e0960,0x1561cb6:0x64e11e8,
    0x1561cd6:0x64e0f70,0x1561da2:0x64e0960,0x1561e2c:0x44b859,
    0x1536757:0x64e0ee0,0x153677b:0x64e0ee8,0x153678f:0x64e0ee8,
    0x15367a5:0x64e0ef0,0x15368b7:0x64dfca8,0x153694f:0x150caf0,
}
LITERALS={
    0x433785:b'\xc0\x07/active\0',0x4305a3:b'\x14latest_remote_index_\xc0\0',
    0x439f00:b'\xc0\x01/\xc0\x05.json\0',0x459f60:b'json',0x43d024:b'\xc0\x01.\xc0\0',
    0x44f615:b'\xc0\x12/hyperliquid_data/\xc0\0',0x918890:b'node_artifact_2',
    0x9188e2:b'node-artifact-2',0x9382bc:b'called `Result::unwrap()` on an `Err` value',
    0x43be7f:b'+unable to load node artifact, downloading: \xc0\0',
    0x434d8b:b'%failed to get remote artifact index: \xc0\0',
    0x433c99:b'!failed to download new artifact: \xc0\0',
    0x44b859:b'\x14sleep_retry retried \xc0\x11 for sleep times \xc0\n last err \xc0\0',
}


def evidence(retry,life):
    im=retry.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    assert resolve_import(im,0x64e11e8,'.rela.dyn',6)=='clock_nanosleep'
    assert struct.unpack('<3d',read(im,0x466aa8,24))==(1.0,3.0,10.0)
    assert struct.unpack('<d',read(im,0x4593d0,8))==(5.0,)
    for slot,pos in [(0x649dbf8,0x918890),(0x649dca0,0x9188e2)]:
        assert rel[slot]==pos and struct.unpack('<Q',read(im,slot+8,8))==(15,)
    for pc,literal in LITERALS.items():
        assert read(im,pc,len(literal))==literal,hex(pc)
    locations={}
    for slot,line,col in [(0x649dcb0,77,31),(0x649dc58,42,54),(0x649dc70,50,45),(0x649dc88,56,33)]:
        loc=im.location(slot,rel)
        assert loc==('node/src/artifact.rs',line,col)
        locations[hex(slot)]=loc
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    machines=[retry.machine,life.machine]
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
        if start in (0x4ec71b0,0x4e4cbb0,0x5942c00,0x59429e0,0x15880c0,0x1535e50,0x1561bb0,0x1536720):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    for pc,addr in REF.items():
        op=ops[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,hex(pc)
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,slots={hex(k):hex(v) for k,v in SLOTS.items()},
        imports={'0x64e11e8':'clock_nanosleep'},
        instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in reached]
                      for pc in sorted(chosen)},
        steps=sum(m.steps for m in machines),visited=len(reached)),ops


def controls(retry,life,ops):
    out={}
    def change(run,pc,sample):
        op=ops[pc]
        i=int(op.bytes[0]==15) if op.mnemonic.startswith('j') else op.imm_offset
        byte=op.bytes[i]^1
        before=sample()
        run.set_code_patch({pc+i:byte})
        try:
            after=sample()
        finally:
            run.set_code_patch({})
        assert before!=after,(hex(pc),before)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    def query(attempts):
        return [retry.index(attempts),retry.attempts,retry.waits,retry.number_error]
    change(retry,0x1535e66,lambda:query([(1,b'')]*3+[(0,b'82')]))
    change(retry,0x1536828,lambda:query([(1,b'45'),(0,b'87')]))
    change(retry,0x1561dba,lambda:query([(1,b'')]*2+[(0,b'82')]))
    for pc,raw in [(0x158835f,b'+32'),(0x1588397,b'9'),(0x15883e8,b'0000000000000000:'),
                   (0x15883be,b'10000000000000000'),(0x15883f5,b'10000000000000000')]:
        change(retry,pc,lambda:query([(0,raw)]))
    change(life,0x4e4ccd1,lambda:life.tick(2,8,8,'none'))
    change(life,0x4ec71d4,lambda:life.startup(1,'good',25,'none'))
    change(life,0x5942c37,lambda:life.startup(2,'miss',25,'save'))
    change(life,0x4e4cece,lambda:life.tick(2,8,9,'save'))
    return out


if __name__=='__main__':
    im=load_image()
    r=Retry(im,sys.argv[1])
    life=Lifecycle(im)
    sizes=tables(r,life,False)
    interrupted=r.acquire([(-1,b''),(0,b' 42 ')],True)
    assert interrupted==b'42' and r.waits==[[1,0],[0,250000000]]
    result,ops=evidence(r,life)
    result.update(counts=sizes,interrupted=r.waits,
        checksums={key:hashlib.sha256((HERE/(key+'.tsv')).read_bytes()).hexdigest() for key in sizes},
        controls=controls(r,life,ops))
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[2:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,sizes,result['steps'],'steps',result['visited'],'visited',len(result['controls']),'controls')

