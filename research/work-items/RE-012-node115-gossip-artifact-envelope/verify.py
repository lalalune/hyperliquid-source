"""RE-012 raw artifact download evidence for node #115."""
from collections import Counter
import hashlib
import json
import sys

import capstone as cs
from envelope import Envelope, HERE, FS, SHA256, load_image
from inputs import table, cases, dump, packet, BASE, A, B
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-signed-artifact'))
from evidence import evidence
from comparison import read

SLOTS={
    0x64e0ed0:0x1535e50,0x64e0960:0x1536720,0x64dfca8:0x16815e0,
    0x64dfc30:0x479266,0x64e08f8:0x5c56b60,0x64e1328:0x5c56dd0,0x64e0bd0:0x2eabce0,
}
REF={
    0x50d99ac:0x91c2b0,0x50d99c3:0x64e0ed0,0x1535e5f:0x466aa8,
    0x1535e6c:0x1561bb0,0x1561c3f:0x64e0960,0x1561da2:0x64e0960,
    0x15368b7:0x64dfca8,0x153694f:0x150caf0,0x150cb01:0x64dfc30,
    0x50d9a1f:0x5258780,0x50d9ae6:0x50da0e0,0x52587ce:0x5264220,
    0x526439a:0x64e08f8,0x526447a:0x52590c0,0x5264514:0x525e990,
    0x52645d7:0x525e990,0x52646a9:0x525aa20,0x52647d0:0x525aa20,
    0x525ea51:0x58c4320,0x58c43f7:0x5268380,0x5268675:0x64e08f8,
    0x5268898:0x525f7d0,0x5268969:0x525f7d0,0x5268a17:0x525d910,
    0x525f8ac:0x4ef71b0,0x4ef7237:0x64e0bd0,0x5259076:0x5c56920,
}


def static(run):
    # Reuse the signed-payload packet's independent FDE and instruction
    # length check on this earlier start point, including the serializer.
    result,ops=evidence(run)
    im=run.image
    rel=im.relative()
    assert all(rel[k]==v for k,v in SLOTS.items())
    assert read(im,0x91c2b0,30)==b'download_signed_indexed_upload'
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    for start in (0x1535e50,0x1561bb0):
        _,end=im.exact_fde(start)
        blob=read(im,start,end-start)
        decoded=list(md.disasm(blob,start))
        assert sum(op.size for op in decoded)==len(blob)
        ops.update((op.address,op) for op in decoded)
        result['fdes'][hex(start)]=dict(end=hex(end),file=im.offset(start),
            instructions=len(decoded),visited=0,sha256=hashlib.sha256(blob).hexdigest())
    for pc,target in REF.items():
        op=ops[pc]
        found=pc+op.size+op.disp if 'rip' in op.op_str else op.operands[-1].imm
        assert found==target,hex(pc)
    for pc in FS:
        assert ops[pc].bytes[0]==0x64 and pc in run.machine.seen
    chosen=set(REF)|set(FS)
    for start in [0x50d96c0,0x1536720,0x16815e0,0x150caf0,0x5258780,0x5264220,
                  0x525e990,0x58c4320,0x5268380,0x525f7d0,0x2eabce0,0x4ef71b0]:
        _,end=im.exact_fde(start)
        chosen.update(pc for pc in ops if start<=pc<end)
    result['instructions']={hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic+' '+ops[pc].op_str,
        pc in run.machine.seen] for pc in sorted(chosen)}
    result['slots'].update({hex(k):hex(v) for k,v in SLOTS.items()})
    return result,ops


def controls(run,ops):
    out={}
    def control(pc,raw,expected=32,delta=1):
        op=ops[pc]
        assert op.imm_offset and op.mnemonic in ('cmp','xor','and','mov')
        pos=op.imm_offset
        byte=op.bytes[pos]^delta
        def sample():
            answer=run.download(raw,expected)
            return [answer,run.trace,(run.digest or b'').hex()]
        before=sample()
        run.set_code_patch({pc+pos:byte})
        try:
            after=sample()
        finally:
            run.set_code_patch({})
        assert before!=after,(hex(pc),before)
        out[hex(pc)]=dict(pos=pos,byte=byte,before=before,after=after)
    full=dump(packet())
    for pc in (0x52642c6,0x52643d4,0x52643f3,0x52643f9,
               0x52686a4,0x52686ad,0x52686b6,0x4ef71ba,0x2eabcf8):
        control(pc,full)
    control(0x52642bd,dump([BASE,A,B]))
    control(0x50d9ade,full,33)
    control(0x150cc22,'\u3000'.encode()+full)
    return out


def mismatch(run):
    # Initial projection started too late and supplied invalid UTF-8 to
    # the string reader. Preserve both traces for this failed comparison.
    raw=dump(packet()).replace(b'"c":',b'"meta":"\xff","c":')
    before=run.download(raw,prepared=True)
    trace=run.trace
    early=run.raw
    after=run.download(raw)
    assert before.startswith('32|') and after=='utf8' and not run.trace
    return dict(raw=raw.hex(),prepared_answer=before,prepared_compact=early.hex(),
                prepared_trace=trace,corrected_answer=after)


def seed_checks(run):
    data=[]
    for raw in [dump(packet(dict(BASE,extra={str(i):i for i in range(9)}))),
                dump(packet()).replace(b'"c":',b'"k":0,"j":[],"k":1,"c":')]:
        variants=[]
        for seed in [1,32,97,192]:
            answer=run.download(raw,seed=seed)
            variants.append([answer,run.raw.hex(),run.digest.hex(),run.trace])
        assert all(x==variants[0] for x in variants)
        data.append([raw.hex(),variants[0]])
    return data


if __name__=='__main__':
    run=Envelope(load_image(),sys.argv[1])
    data=table(run)
    assert (HERE/'cases.tsv').read_bytes()==data.encode()
    result,ops=static(run)
    answers=[line.split('\t')[-1] for line in data.splitlines()[1:]]
    counts=Counter('accepted' if '|' in s else 'index' if s.startswith('invalid index: ') else s
                   for s in answers)
    result.update(cases=len(answers),outcomes=dict(counts),prefixes=len(dump(packet())),
        digests=len(run.hashes_by_input),case_sha256=hashlib.sha256(data.encode()).hexdigest(),
        negative=mismatch(run),seeds=seed_checks(run),controls=controls(run,ops))
    path=HERE/'records.json'
    doc=(json.dumps(result,indent=2)+'\n').encode()
    if sys.argv[2:]==['--write']:
        path.write_bytes(doc)
    assert path.read_bytes()==doc
    print(SHA256,result['cases'],'downloads',result['prefixes'],'truncations',
          result['digests'],'distinct inputs',result['steps'],'steps',result['visited'],'visited',
          len(result['controls']),'controls')
    print(result['outcomes'])

