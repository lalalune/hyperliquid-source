#!/usr/bin/env python3
"""Offline static evidence and independent arithmetic projections. MIT."""
import hashlib,io,itertools,json,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2f0f3b0,0x2f0f93a
S=10**14; W=2**64; M=W-1
RANGES=[(0x2f0f47a,0x2f0f4d6),(0x2f0f51a,0x2f0f57e),(0x2f0f5c2,0x2f0f5cc),(0x2f0f6bf,0x2f0f7d5)]
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(data):
    elf=ELFFile(io.BytesIO(data));sections=list(elf.iter_sections())
    def read(va,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size'])
        off=s['sh_offset']+va-s['sh_addr'];return data[off:off+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=list(md.disasm(read(START,END-START),START));assert sum(x.size for x in rows)==END-START
    selected=[x for x in rows if any(a<=x.address<b for a,b in RANGES)]
    raw=''.join(f'{x.address:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip()+'\n' for x in selected)
    rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    calls=[]
    for x in selected:
        if x.mnemonic=='call':
            op=x.operands[0];assert op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP
            slot=x.address+x.size+op.mem.disp;calls.append([hex(x.address),hex(slot),hex(rel[slot])])
    assert [c[0] for c in calls]==['0x2f0f4b7','0x2f0f550','0x2f0f6cc','0x2f0f6f4','0x2f0f75d','0x2f0f799']
    assert all(c[1]=='0x64dfaf8' for c in calls if c[0]!='0x2f0f6cc')
    return {'body_sha256':sha(read(START,END-START)),'instructions':len(rows),'selected_instructions':len(selected),'calls':calls},raw

def projection(a,b,c,d):
    # Integer word/flag projection of selected observations, not a target emulator.
    p=a*b;q=c*d;lo=p%W;hi=p//W
    fp=p//S;fq=q//S
    first=hi<=S-1
    # cmp MAX,low never borrows; the following sbb checks the high word.
    second=q//W<=S-1
    rem=p-fp*S;increment=int(rem!=0)
    ceil_lo=(fp%W+increment)%W
    ceil_hi=fp//W+int(fp%W+increment>=W)
    bad_ceil=ceil_hi!=0 or (a==0 and ceil_lo!=0)
    if bad_ceil:reason='ceil_overflow';ratio=None
    elif not second:reason='denominator_overflow';ratio=None
    elif fq==0:reason='zero_denominator';ratio=0
    else:
        full=ceil_lo*S//fq
        if full//W:reason='ratio_overflow';ratio=None
        else:reason='capped' if full>S else 'uncapped';ratio=min(S,full)
    return (int(first),fp%W if first else 0,int(second),fq%W if second else 0,1 if ratio is not None else 2,ratio or 0),reason

def fixtures():
    vals=[0,1,2,S-1,S,S+1,2**53-1,2**53,2**53+1,2**63,M-1,M]
    yield from itertools.product(vals,repeat=4)
    # Construct exact quotient/remainder and ceil-carry boundaries with u64 factors.
    for a,b in [((W*S-1)//(S+1),S+1),(M,S-1),(M,S),(M,S+1),(S,W//S),(S+1,W//S),(1,S-1),(1,S),(1,S+1)]:
        for c,d in [(0,M),(1,1),(1,S-1),(1,S),(1,S+1),(M,S),(M,S+1),(M,M)]:yield a,b,c,d
    state=0x1153908
    for _ in range(4096):
        row=[]
        for _ in range(4):state=(state*6364136223846793005+1442695040888963407)&M;row.append(state)
        yield tuple(row)

def main():
    record=sys.argv[1:]==['--record'];assert record or not sys.argv[1:]
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
    obs,raw=decode(data)
    sys.path.insert(0,str(ROOT/'tools'));from fde_extents import fde_extents
    _,fs,_=fde_extents(data);f=next(f for f in fs if f['start']==START);assert f['end']==END
    obs['fde']={k:hex(f[k]) if f[k] is not None else None for k in ('start','end','fde','cie','lsda')}
    obs['target_sha256']=SHA
    # Frozen instruction/operand listing is independently checked before every replay.
    if not record:assert raw==(HERE/'selected.asm').read_text(encoding="utf-8")
    controls=[]
    for name,va in [('product_offset',0x2f0f487),('floor_guard',0x2f0f4c5),('ceiling_increment',0x2f0f71b),('ceiling_carry',0x2f0f722),('denominator_guard',0x2f0f775),('zero_denominator_branch',0x2f0f785),('ratio_highword_branch',0x2f0f7a2),('failure_tag',0x2f0f7a7),('clamp_condition',0x2f0f7cb)]:
        b=bytearray(data);b[va-0x1000]^=1
        try:
            _,altered=decode(b);assert altered==raw
        except (AssertionError,KeyError,StopIteration):controls.append(name)
        else:raise AssertionError('unrejected '+name)
    obs['controls_rejected']=controls
    rows=list(fixtures());counts={};expected=bytearray()
    for row in rows:
        result,reason=projection(*row);counts[reason]=counts.get(reason,0)+1;expected+=struct.pack('<6Q',*result)
    assert set(counts)=={'ceil_overflow','denominator_overflow','ratio_overflow','zero_denominator','capped','uncapped'}
    # Floor fits at MAX*S; adding a remainder can overflow the ceiling before clamping.
    assert projection((W*S-1)//(S+1),S+1,0,0)[0][0]==1
    assert projection((W*S-1)//(S+1),S+1,0,0)[0][4]==2
    assert projection(M,S,1,S)[0][4]==2 # ratio overflow despite valid numerator
    assert projection(1,1,1,S)[0][-1]==S # ceil=1, not floor=0
    assert projection(1,1,1,S-1)[0][-1]==0 # zero denominator is admitted
    assert projection(M,M,0,0)[0][4]==2 # numerator rejection precedes zero denominator
    inp=b''.join(struct.pack('<4Q',*r) for r in rows)
    with tempfile.TemporaryDirectory(prefix='w25-admission-',dir=ROOT/'work') as tmp:
        for opt in ['0','3']:
            exe=Path(tmp)/('admission-'+opt)
            subprocess.run(['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'admission.rs'),'-o',str(exe)],check=True)
            assert subprocess.check_output([str(exe)],input=inp)==expected
    obs['projection']={'fixtures':len(rows),'words_per_fixture':6,'categories':counts,'input_sha256':sha(inp),'output_sha256':sha(expected),'opt_levels':[0,3]}
    if record:
        (HERE/'selected.asm').write_text(raw, encoding="utf-8");(HERE/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    else:assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==obs
    print('PASS static FDE, full decode, selected instructions, six resolved calls, nine corruption controls')
    print(json.dumps(obs['projection'],sort_keys=True))
if __name__=='__main__':main()
