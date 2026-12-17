"""Export #115 evidence for the node-artifact handoff to gossip."""
import hashlib
import json
import struct
import sys

import capstone as cs
from compare import table, setup
from driver import Artifact
from snapshot import key, READERS, HERE, SHA256, load_image, BASE, LOCK, CONFIG, PAIRS
from staking_listed_set115 import RSP, R15, STACK_TOP, decode
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-state-admission'))
from lanes import Lanes

SITES = [
    (0x2ad8b5f,0x2ad8ba5,0x2ad8bca,0x64479a0,0x90),
    (0x2cae38a,0x2cae3d6,0x2cae3f6,0x644de40,0x170),
    (0x5a67ec8,0x5a67f14,0x5a67f38,0x64b8738,0x90),
]
REF = {
    0x2cb73e7:0x64e7418,0x2aebdc7:0x64e7418,
    0x2cb7771:0x2cbbbe0,0x2cbc044:0x64df508,0x2cbc06b:0x2b41b70,
    0x2b42429:0x2af45f0,0x2af4d07:0x2ad7140,
    0x4ec7256:0x59429e0,0x4ec732a:0x50da0e0,0x4ec7509:0x50d96c0,
    0x4ec758f:0x649dc08,0x4ec759a:0x91889f,0x4ec75bb:0x567c260,
    0x4ec764b:0x649dc20,0x4ec765c:0x4f2baf0,0x4ec76c3:0x64e1750,
    0x4f2bb7c:0x4fc1160,0x4f2c33e:0x4fc1160,0x4e4cd38:0x50d96c0,0x50d9ae6:0x50da0e0,
    0x4e4d2c8:0x649dc58,0x4e4d2cf:0x4f23720,0x4f237bf:0x4fcc810,
    0x4e4d2e0:0x4593d0,0x4e4d2e8:0x64e0f70,
    0x29d0e49:0x2a51460,0x29d1652:0x2a51460,0x4f1967f:0x4fc08b0,0x4f19e7c:0x4fc08b0,
}
# One set of successful edge and resume choices. These are tagged
# transfers between addresses, not a complete async dispatcher.
STORES = [
    [0x2cb73ed,0x2cb74fb,0x2cb7745],
    [0x2cbbc52,0x2cbbe47,0x2cbbe5f,0x2cbbe64,0x2cbbe69,0x2cbbe9f,0x2cbbfde,0x2cbc00d],
    [0x2b41bc5,0x2b41be9,0x2b41c3b,0x2b423db,0x2b423fe],
    [0x2af4637,0x2af46e4,0x2af4766,0x2af4c7e,0x2af4c86,0x2af4cbd,0x2af4cc2,0x2af4cd1],
    [0x2ad7198,0x2ad719c,0x2ad7ca7,0x2ad7cee,0x2ad842a,0x2ad8459,0x2ad8521,0x2ad8620,0x2ad8b7f],
]
EDGES = [0x2cb775a,0x2cb7769,0x2cbc034,0x2cbc03c,0x2cbc04a,0x2cbc051,0x2cbc060,
         0x2b41b93,0x2b41bd0,0x2b41bf8,0x2b41c27,0x2b4241a,0x2b42423,
         0x2af4cf0,0x2af4cff,0x2ad7168,0x4fc1232,0x4fc1310,0x50d96d1,
         0x50d980e,0x50d9994,0x50d9ade,0x50d9ae3,0x50da113,0x50da11b,
         0x50da4dd,0x50da4e6,0x50da4f8,0x50da4fb,0x50da57f,0x56472f8,0x56473b1]


def raw(im,pc,n):
    start=im.offset(pc)
    return im.blob[start:start+n]


def transfers(ops):
    tag=bytes(range(1,9))
    for i,pcs in enumerate(STORES):
        t=Lanes(lambda a,b:[ops[a]])
        if not i:
            t.reg['rax']=tag
        else:
            t.put('rbx',offset,tag)
        for pc in pcs:
            op=ops[pc]
            if op.mnemonic=='movq':
                dest,src=op.operands
                t.reg[op.reg_name(dest.reg)]=t.reg.get(op.reg_name(src.reg),bytes(8))+bytes(8)
            elif op.mnemonic=='punpcklqdq':
                dest,src=op.operands
                x,y=op.reg_name(dest.reg),op.reg_name(src.reg)
                t.reg[x]=t.reg.get(x,bytes(8))[:8]+t.reg[y][:8]
            elif pc==0x2af4c86:
                assert op.op_str=='rcx, 0x10' and t.reg['rcx']==tag
                # Follow the inner pointer obtained from the Arc.
                tag=bytes(range(17,25))
                t.reg['rcx']=tag
            else:
                t.run(pc,pc)
        if i==0:
            offset=0x1740-ops[0x2cb775a].disp
            t.expect('rbx',0x1740,tag)
        elif i==1:
            offset=0x6b8-ops[0x2cbc034].disp
            t.expect('rsp',0x6b8,tag)
        elif i==2:
            offset=0x68-ops[0x2b4241a].disp
            t.expect('rbx',0x68,tag)
        elif i==3:
            offset=0x138-ops[0x2af4cf0].disp
            t.expect('rbx',0x138,tag)
        else:
            assert t.reg['rdx']==tag


def evidence(run):
    im=run.image
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    rel=im.relative()
    assert rel[0x64e7418]==0x4ec71b0 and rel[0x64e7370]==0x56471b0
    assert raw(im,0x449029,25)==b'node/src/gossip_config.rs'
    assert raw(im,0x91889f,13)==b'node_artifact'
    assert raw(im,0x43376d,23)==b'\x0finvalid index: \xc0\x04 != \xc0'
    chosen=set(EDGES)|REF.keys()|set(sum(STORES,[]))|{s[0] for s in SITES}
    reached=run.machine.seen.copy()
    ops,fdes={},{}
    for start in sorted({im.fde(pc)[0] for pc in chosen|reached}):
        _,end=im.exact_fde(start)
        body=raw(im,start,end-start)
        decoded=list(md.disasm(body,start))
        assert sum(op.size for op in decoded)==len(body)
        hits=[op for op in decoded if op.address in reached]
        for op in hits:
            assert run.machine.cache[op.address].size==op.size
        ops.update((op.address,op) for op in decoded)
        fdes[hex(start)]=dict(end=hex(end),file=im.offset(start),instructions=len(decoded),
            visited=len(hits),sha256=hashlib.sha256(body).hexdigest())
        if start in (0x4ec71b0,0x4e4cbb0,0x567c260,0x4fcc810,0x2a51460,0x4fc08b0,0x50da0e0):
            chosen.update(op.address for op in decoded)
    assert sum(v['visited'] for v in fdes.values())==len(reached)
    def target(pc):
        op=ops[pc]
        return pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
    for pc,addr in REF.items():
        assert target(pc)==addr,hex(pc)
    locations={}
    for a,call,gate,loc,dst in SITES:
        assert target(a)==0x449029 and target(gate)==0x64e7370
        assert target(call)==READERS[int(a==0x5a67ec8)]
        assert im.location(loc,rel)==('node/src/gossip_config.rs',387,27)
        pc=a
        subset=[]
        while pc<=gate:
            chosen.add(pc)
            subset.append(ops[pc])
            pc+=ops[pc].size
        assert [op.address for op in subset if op.mnemonic=='call']==[call,gate]
        assert any(op.mnemonic=='lea' and op.op_str.startswith('r9,') and target(op.address)==loc
                   for op in subset)
        for reg in ['rdi','r8']:
            assert any(op.mnemonic=='lea' and op.op_str==f'{reg}, [rsp + {dst:#x}]' for op in subset)
    for a in (0x649dc08,0x649dc20,0x649dc58,*(row[3] for row in SITES)):
        locations[hex(a)]=im.location(a,rel)
    transfers(ops)
    assert ops[0x2cbc03c].operands[-1].imm==0x1158
    return dict(target_sha256=SHA256,capstone=cs.__version__,fdes=fdes,
        locations=locations,slots={hex(k):hex(rel[k]) for k in (0x64e7418,0x64e7370)},
        instructions={hex(a):[ops[a].bytes.hex(),ops[a].mnemonic+' '+ops[a].op_str,a in reached]
                      for a in sorted(chosen)},
        steps=run.machine.steps,visited=len(reached)),ops

def index_check(run,expected,found):
    # Resume after the IndexedArtifactSerde decoder with a successful
    # node-content envelope. Stop before formatting or dropping an error.
    run.start(False)
    m=run.machine
    stack=STACK_TOP-0x2000
    m.regs[RSP]=stack
    m.regs[R15]=CONFIG
    run.memory.write(stack+0xc0,8,int(expected is not None))
    run.memory.write(stack+0xb8,8,expected or 0)
    run.memory.put_bytes(stack+0x160,struct.pack('<QQQ',5,1,0)+bytes(40))
    run.memory.write(stack+0x210,8,found)
    pc=0x50da3fb
    for _ in range(100):
        if pc==0x50da548:
            return False
        if pc==0x50da543:
            assert run.memory.read(CONFIG+56,8)==found
            return True
        if pc not in m.cache:
            m.cache[pc]=decode(m.read_code,pc)
        m.seen.add(pc)
        m.steps+=1
        pc=m.step(m.cache[pc])
    raise AssertionError('no return')


def startup(run):
    out=[]
    indexes=[0,1,(1<<63)-1,1<<63,(1<<64)-1]
    for chain in range(4):
        for miss in (False,True):
            for index in indexes:
                raw_value,trace=run.boot(chain,miss,index)
                fields=struct.unpack('<QQQQQQdQ',raw_value)
                if chain in (0,1):
                    # The second word is not initialized when the first
                    # discriminant is zero. Do not compare this word.
                    assert fields[0]==0 and fields[2:]==(0,1,0,0,0.0,0)
                    assert not trace and run.thread is None
                else:
                    assert raw_value==run.new
                    assert trace==(['cache','index','download','spawn'] if miss
                                   else ['cache','verify','spawn'])
                out.append([chain,miss,index,raw_value.hex(),trace])
    return out


def polls(run):
    out=[]
    indexes=[0,1,2,(1<<63)-1,1<<63,(1<<63)+1,(1<<64)-2,(1<<64)-1]
    for old in indexes:
        for new in indexes:
            run.start(False)
            before=run.value([],0.0,False,old,PAIRS)
            run.publish(before)
            after=run.value([],0.375,False,new,PAIRS+4096)
            end,trace=run.poll(old,new,after)
            assert trace==(['index','download','save','sleep'] if old<new else ['index','sleep'])
            assert run.memory.bytes_at(LOCK+8,64)==(after if old<new else before)
            assert end==max(old,new)
            out.append([old,new,end,trace])
    return out


def checks(run):
    indexes=[0,1,(1<<63)-1,1<<63,(1<<64)-1]
    out=[]
    for expected in [None,*indexes]:
        for found in indexes:
            accepted=index_check(run,expected,found)
            assert accepted==(expected is None or found==expected)
            out.append([expected,found,accepted])
    return out


def controls(run,ops):
    out={}
    def control(pc,probe,delta=1):
        op=ops[pc]
        i=op.disp_offset if op.mnemonic=='movsd' else int(op.bytes[0]==0x0f)
        byte=op.bytes[i]^delta
        before=probe()
        run.set_code_patch({pc+i:byte})
        try:
            after=probe()
        finally:
            run.set_code_patch({})
        assert before!=after,(hex(pc),before,after)
        out[hex(pc)]=dict(offset=i,byte=byte,before=before,after=after)

    def announcement():
        run.start(False)
        return run.poll(77,77,run.value([],0.0,False,77,PAIRS))[1]
    control(0x4e4ccd1,announcement)
    control(0x50da4fb,lambda:index_check(run,77,78))
    control(0x50da4e6,lambda:index_check(run,77,78))
    # Change which double the reader takes. At +6e8 the index is
    # interpreted as a small positive subnormal instead of a fraction of 1.
    setup(run)
    def vote():
        run.start(track)
        run.publish(run.value([(key(7),key(7))],1.0,tree,77,PAIRS))
        run.snapshot(reader)
        return run.vote_map()
    for reader,pcs in zip(READERS,[(0x2a5174e,0x2a51a1f),(0x4fc0b9e,0x4fc0e6f)]):
        for track,pc in enumerate(pcs):
            tree=bool(track)
            control(pc,vote,8)
    control(0x4ec71d4,lambda:run.boot(1,False,0)[1])
    return out


if __name__=='__main__':
    run=Artifact(load_image())
    boot=startup(run)
    ticks=polls(run)
    indexes=checks(run)
    data=table(run)
    assert (HERE/'cases.tsv').read_bytes()==data.encode()
    result,ops=evidence(run)
    result.update(boot=boot,polls=ticks,index_checks=indexes,
        controls=controls(run,ops),cases=len(data.splitlines())-1,
        case_sha256=hashlib.sha256(data.encode()).hexdigest())
    path=HERE/'records.json'
    data=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,len(boot),'starts',len(ticks),'polls',len(indexes),'index checks',
          result['cases'],'snapshot pairs',result['steps'],'steps',result['visited'],'visited',
          len(result['controls']),'changed decisions')
