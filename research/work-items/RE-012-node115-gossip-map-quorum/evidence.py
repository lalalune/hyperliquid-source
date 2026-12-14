"""RE-012. Compare the ordered map paths to immutable #115 instruction records."""
import hashlib
import json
import sys
from unittest.mock import patch

import capstone as cs
from cases import table
from machine import HERE, Maps, load_image, key, LEFT, GATE, LOOKUP
from policy import SHA256
sys.path.insert(0,str(HERE.parent/"RE-012-node115-gossip-state-admission"))
import lanes
from verify import Slice, resolve_import

SLOTS = {
    0x64e7370:GATE, 0x64e0ad0:LEFT, 0x64e0ad8:0x1536a90,
    0x64e8640:0x4f3b0f0, 0x64e8668:0x4f3b530,
}
CALLS = {
    0x273934c:0x24e80f0, 0x273935b:0x232c5f0, 0x27393a7:0x2dafd30, 0x27393d7:0x2dd25f0,
    0x2ad87ae:0x2464120, 0x2ad88c1:0x24ec670, 0x2ad8a50:0x2467470, 0x2ad8a66:0x24f49f0,
    0x2ad8ba5:0x29d0dd0, 0x2ad8bca:0x64e7370,
    0x5647226:0x38d2920, 0x56472bd:0x5acb4f0, 0x56472e4:0x64e0ad0, 0x564741d:0x5346790,
    0x561b5b1:0x64dfb50, 0x561b667:0x57faad0, 0x561b778:0x38d2920, 0x561b788:0x64e0ad8,
    0x561b81c:0x5630000, 0x5b9a2de:LOOKUP, 0x5b9a4fd:LOOKUP,
    0x2dafd5e:0x2318520, 0x2dafd9c:0x23abf60, 0x2dafdcf:0x24d0960,
    0x2dafe02:0x26c75f0, 0x2dafe14:0x64e8640,
    0x2dd2609:0x232be90, 0x2dd265a:0x2318520, 0x2dd269d:0x23b6cc0,
    0x2dd2702:0x24d0960, 0x2dd275c:0x26c75f0, 0x2dd276e:0x64e8668,
}


def projection(im):
    s = Slice(im)
    first, second = bytes(range(146,178)), bytes(range(178,210))
    both = first+second
    seen = []
    stack, out = lanes.STACK, lanes.OUT

    class MapsThroughReply(lanes.Lanes):
        def run(self, lo, hi):
            if lo == 0x27394b9:
                self.put("r15",0,first)
                super().run(0x27393ac,0x27393c7)
                self.put(stack,0x10,second)
                super().run(0x27393e0,0x27393ef)
            super().run(lo,hi)
            if hi in (0x2739521,0x2ce24b6):
                self.expect(out,0,both)
                seen.append(hi)
            if hi == 0x2ad8723:
                self.expect(out,0x468,both)
                seen.append(hi)
                # Clone outputs are fresh descriptors. Assign the tags of
                # their respective inputs to track ownership, not pointer equality.
                for src, dst, start, stop in [
                    (0x2ad8738,0x2ad88b9,0x2ad88c6,0x2ad88e5),
                    (0x2ad8a57,0x2ad8a5e,0x2ad8a6b,0x2ad8a8a),
                ]:
                    assert s.op(src).op_str.startswith('rsi, [rbx + ')
                    assert s.op(dst).op_str == 'rdi, [rsp + 0x90]'
                    self.put(stack,0x90,self.get(out,s.op(src).disp,32))
                    super().run(start,stop)
                    if src==0x2ad8738:
                        super().run(0x2ad89eb,0x2ad8a0c)
            if hi==0x2ad8b07:
                super().run(0x2ad8b0f,0x2ad8b57)
                self.expect(stack,0x350,both+lanes.FIRST)
                seen.append(hi)
    with patch.object(lanes,'Lanes',MapsThroughReply):
        trace=lanes.reply(s.span,1)
    assert seen==[0x2739521,0x2ce24b6,0x2ad8723,0x2ad8b07]
    assert s.op(0x2ad8b95).op_str=='rdi, [rsp + 0x90]'
    assert s.op(0x2ad8bb7).op_str=='rcx, [rsp + 0x350]'
    assert s.op(0x2ad8bbf).op_str=='r8, [rsp + 0x90]'
    return trace, s.chosen


def controls(run, insns):
    run.init()
    x,y=run.build(LEFT,2)
    lookup={1:x,2:y,7:key(7)}
    left=[(key(1),1),(key(2),2)]
    right=[(key(7),7)]
    pairs=[(key(7),key(7))]
    out={}
    for pc,tree,f,rows in [
        (0x56472f6,False,0.5,right),
        (0x5647435,False,0.0,[]),
        (0x564748a,False,1.0,right),
        (0x561b80a,False,0.5,right),
        (0x561b78e,False,0.5,right),
        (0x561b793,False,0.5,right),
        (0x561b66e,False,0.5,right),
        (0x561b623,True,0.5,right),
    ]:
        op=insns[pc]
        if op.mnemonic=='cmp':
            assert op.imm_size==1
            idx=op.imm_offset
        else:
            assert op.mnemonic.startswith('j')
            idx=int(op.bytes[0]==0x0f)
        args=(2,left,rows,pairs,f,lookup,tree)
        before=run.check_map(*args)
        altered=op.bytes[idx]^1
        run.set_code_patch({pc+idx:altered})
        try:
            after=run.check_map(*args)
        finally:
            run.set_code_patch({})
        assert before[0]!=after[0],(hex(pc),before,after)
        out[hex(pc)] = dict(offset=idx, byte=altered,tree=tree,fraction=f,
                            right=len(rows),before=before,after=after)
    return out


def scan(im, chosen, visited):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail=True
    rel=im.relative()
    for slot, addr in SLOTS.items():
        assert rel[slot]==addr
    assert resolve_import(im,0x64dfb50,'.rela.dyn',6)=='memcmp'
    insns, fdes={},{}
    starts={im.fde(pc)[0] for pc in chosen | visited | CALLS.keys()}
    for start in sorted(starts):
        _,end=im.exact_fde(start)
        pos=im.offset(start)
        body=im.blob[pos:pos+end-start]
        decoded=list(md.disasm(body,start))
        assert sum(op.size for op in decoded)==len(body)
        hits=[op.address for op in decoded if op.address in visited]
        fdes[hex(start)]=dict(end=hex(end),file=pos,instructions=len(decoded),
            visited=len(hits),sha256=hashlib.sha256(body).hexdigest())
        insns.update((op.address,op) for op in decoded)
    for pc,addr in CALLS.items():
        op=insns[pc]
        target=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert target==addr,(hex(pc),hex(target),hex(addr))
    return insns,fdes


def main():
    run=Maps(load_image())
    trace,chosen=projection(run.image)
    if sys.argv[1:]==['--controls']:
        ops,_=scan(run.image,chosen,set())
        print(controls(run,ops))
        return
    data=table(run)
    assert data.encode()==(HERE/'cases.tsv').read_bytes()
    m=run.machine
    visited=set(m.seen)
    ops,fdes=scan(run.image,chosen,visited)
    assert sum(f['visited'] for f in fdes.values())==len(visited)
    for pc in visited:
        assert m.cache[pc].size==ops[pc].size
    missing={hex(pc) for pc in CALLS if pc>=0x2dafd30 and pc not in visited}
    assert not missing,missing
    selected=chosen|CALLS.keys()|{pc for pc in ops if run.image.fde(pc)[0] in
        (GATE,LOOKUP,0x2dafd30,0x2dd25f0,0x2318520)}
    result=dict(target_sha256=SHA256,capstone=cs.__version__,
        slots={hex(slot):hex(addr) for slot,addr in SLOTS.items()},projection=trace,
        fdes=fdes,instructions={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,pc in visited]
                                for pc in sorted(selected)},
        steps=m.steps,unique_instructions=len(visited),cases=len(data.splitlines())-1,
        case_sha256=hashlib.sha256(data.encode()).hexdigest(),controls=controls(run,ops))
    path=HERE/'records.json'
    blob=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[1:]==['--write']:
        path.write_bytes(blob)
    assert path.read_bytes()==blob
    print(SHA256,result['cases'],'map cases',result['steps'],'steps',
          len(visited),'visited',len(result['controls']),'changed decisions')


if __name__=='__main__':
    main()
