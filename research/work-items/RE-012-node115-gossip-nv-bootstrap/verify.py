"""Pin the NV future and compare bounded executions of the selected branches."""
import hashlib
import json
import struct
import sys
import capstone as cs

from replay import Replay, HERE, SHA256, load_image, MAX
from streams import sample, gap, tables

SLOTS={
    0x64e0520:0x5cf3b90,0x64e1358:0x5ce94c0,0x64e0848:0x5cf2b50,0x64e0f70:0x15ed960,
    0x64e1f30:0x5c826c0,0x64df6b8:0x1680e80,0x64ebb78:0x4fad710,0x64df6e8:0x141e3a0,
    0x64e87e0:0x457cee0,0x64e0b18:0x150b310,0x64e0ae8:0x5c9b830,0x64e0990:0x1629690,
}
REF={
    0x5a87666:0x5a87a52,0x5a8768d:0x93ba86,0x5a87746:0x64e0b18,0x5a87a64:0x64ebb78,
    0x4fad729:0x4fad74b,0x4fad9e5:0x57f5ee0,0x4fad9ec:0x4fadae4,0x4fad9fa:0x4fadae4,
    0x5a87a72:0x5a87a91,0x5a87a8c:0x5a87fbd,0x5a87cf7:0x5a87fbd,
    0x5a87fc4:0x5a84333,0x5a88065:0x93ba3b,0x5a88297:0x93bafc,
    0x5a883ae:0x5a88d17,0x5a883be:0x5a83026,0x5a88d1c:0x93bb0e,0x5a88d23:0x64b92e8,
    0x5a88d2f:0x64df6b8,0x1680ea6:0x64e1f30,0x5a8306c:0x93bb63,0x5a830c7:0x458f40,
    0x5a830fc:0x64df508,0x5a83155:0x64df508,0x5a8319d:0x64e0f70,0x5a831c5:0x64df508,
    0x5a83221:0x64e0848,0x5a8339f:0x939ba8,0x5a83698:0x5a6a640,0x5a6a6a4:0x93af2a,
    0x5a6a6e5:0x4593e8,0x5a6a7f4:0x64e0f70,0x5a6b1cf:0x5ab3b90,
    0x5a6b4ff:0x5ab6ce0,0x5a6b78c:0x5ab4390,0x5a6b7d1:0x64e1358,
    0x5a6ba79:0x4326d0,0x5a6bac9:0x44045c,0x5a836cf:0x64e1358,
    0x5a837a8:0x5a83d0c,0x5a837f4:0x5a83a6e,0x5a837fe:0x5a83b4d,
    0x5a83c1d:0x5a83d66,0x5a83f35:0x4326d0,0x5a8417d:0x44af2d,0x5a841df:0x5a84242,
    0x5a8423d:0x5a82cd5,0x5a82cdd:0x5a82e0f,0x5a82d3c:0x5a897e0,0x5a839f6:0x5a83ca1,
    0x5a83cce:0x64b9570,0x5a83cd5:0x64e0520,0x5a82985:0x939b10,0x5a82a1d:0x5a82cd5,
    0x5a82ebd:0x93bb28,0x5a83020:0x5a883c4,0x5a88436:0x5a885e0,0x5a884d7:0x93bb51,
    0x5a8860f:0x435d94,0x5a88626:0x64df6e8,0x5a8438a:0x5a897e0,0x5a84476:0x5a84490,
    0x564aeb1:0x4450c1,0x564adad:0x431d68,
}
DISPLAY={0:0x564ad87,4:0x564ae73}

def read(im,pc,n):
    off=im.offset(pc)
    return im.blob[off:off+n]


def evidence(run):
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    for pc,literal in [(0x93ba86,b'received old client block, is peer behind?'),
                       (0x93ba3b,b'missing client blocks before received client block, bootstrapping from peer'),
                       (0x93bafc,b'starting bootstrap'),(0x93bb0e,b'too many blocks to request'),
                       (0x93bb28,b'added client block batch during bootstrap'),
                       (0x93bb51,b'finished bootstrap'),(0x93bb63,b'node_bootstrap_query'),
                       (0x93af2a,b'gossip_rpc_request'),(0x94d332,b'deadline has elapsed'),
                       (0x4450c1,b'#Could not query client block range \xc0\x01-\xc0\0'),
                       (0x431d68,b'\x0eGossip error: \xc0\0'),(0x44045c,b'\rrequest err: \xc0\0'),
                       (0x4326d0,b'\x0clu::timeout \xc0\x02: \xc0\0'),
                       (0x44af2d,b'\x19bootstrap query timeout: \xc0\0'),
                       (0x435d94,b'\x19bootstrap ended at round \xc0\x0c instead of \xc0\x14, is peer malicious?\0')]:
        assert read(im,pc,len(literal))==literal,hex(pc)
    assert read(im,0x458f40,8)==struct.pack('<d',300)
    assert read(im,0x4593e8,8)==struct.pack('<d',10)
    for key,dest in DISPLAY.items():
        assert 0x92882c+struct.unpack('<i',read(im,0x92882c+4*key,4))[0]==dest
    locations={}
    for pc,suffix,line,col in [(0x64b92e8,'node/src/nv_stream.rs',412,17),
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
        if start in (0x4fad710,0x57f5ee0):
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
    plain=sample(2)
    two=gap(41,101,[0,0])
    for pc,case in [
        (0x5a87666,plain),(0x5a87fc4,plain),(0x5a883ae,plain),
        (0x5a88176,plain),(0x5a83049,plain),(0x5a8300b,two),(0x5a83020,two),
        (0x5a88436,plain),(0x5a883e0,plain),(0x5a88427,plain),
        (0x5a82cdd,plain),(0x5a837f4,plain),(0x5a837fe,plain),
        (0x5a87621,sample(3,pending=1)),(0x4fad9ec,sample(2,owner='2')),
        (0x4fad9fa,sample(2,owner='2')),(0x5a875fd,sample(2,kind=1)),
    ]:
        op=ops[pc]
        assert op.mnemonic.startswith(('j','cmov'))
        i=op.bytes.index(15)+1 if op.mnemonic.startswith('cmov') or op.bytes[0]==15 else 0
        byte=op.bytes[i]^1
        before=run.check_block(**case)
        run.set_code_patch({pc+i:byte})
        try:
            after=run.check_block(**case)
        finally:
            run.set_code_patch({})
        assert before!=after,hex(pc)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)
    return out


if __name__=='__main__':
    run=Replay(load_image())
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
