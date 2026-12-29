#!/usr/bin/env python3
"""Offline compiler comparison. Never executes captured instructions."""
import hashlib, io, json, pathlib, random, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, CallFrameInfo
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P=pathlib.Path(__file__).resolve().parent
ROOT=pathlib.Path.cwd()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2355610,0x23558f1
FLAGS=['--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','panic=unwind','-C','codegen-units=1']
def digest(b): return hashlib.sha256(b).hexdigest()
def elf(b): return ELFFile(io.BytesIO(b))
def readva(e,va,n):
    for s in e.iter_sections():
        if s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS':
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(hex(va))
def decode(b,base):
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(b,base)); assert sum(x.size for x in ins)==len(b)
    starts={x.address for x in ins}; branches=[]
    for x in ins:
        if x.group(CS_GRP_JUMP) and x.operands[0].type==X86_OP_IMM:
            target=x.operands[0].imm
            assert target in starts, (hex(x.address),hex(target))
            branches.append([x.address-base,target-base])
    return ins,branches

def target_record(blob):
    assert digest(blob)==SHA
    e=elf(blob); body=readva(e,START,END-START); ins,branches=decode(body,START)
    eh=e.get_section_by_name('.eh_frame'); ehdata=eh.data(); pos=0; matches=[]
    # Scan record headers, then decode only the focused FDE and its CIE.
    while pos+16<=len(ehdata):
        length=int.from_bytes(ehdata[pos:pos+4],'little')
        if length==0: break
        assert length!=0xffffffff and pos+4+length<=len(ehdata)
        cieptr=int.from_bytes(ehdata[pos+4:pos+8],'little')
        start=eh['sh_addr']+pos+8+int.from_bytes(ehdata[pos+8:pos+12],'little',signed=True)
        if cieptr and start==START: matches.append(pos)
        pos+=4+length
    assert len(matches)==1
    cfi=CallFrameInfo(io.BytesIO(ehdata),len(ehdata),eh['sh_addr'],e.get_dwarf_info().structs,for_eh_frame=True)
    f=cfi._parse_entry_at(matches[0])
    assert isinstance(f,FDE) and f['initial_location']==START and f['address_range']==END-START
    assert f.cie.augmentation_dict['FDE_encoding']==0x1b
    relas={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    calls=[]
    for x in ins:
        if not x.group(CS_GRP_CALL): continue
        o=x.operands[0]; item={'offset':x.address-START,'bytes':x.bytes.hex()}
        if o.type==X86_OP_IMM: item['direct_target']=hex(o.imm)
        else:
            assert o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
            slot=x.address+x.size+o.mem.disp; r=relas[slot]
            item.update(slot=hex(slot),relocation_type=r['r_info_type'],addend=hex(r['r_addend']))
        calls.append(item)
    caller=readva(e,0x2a20e11,5)
    assert caller[0]==0xe8 and 0x2a20e16+int.from_bytes(caller[1:],'little',signed=True)==START
    return dict(sha256=SHA,start=hex(START),end=hex(END),body_hex=body.hex(),body_sha256=digest(body),
        fde_offset=hex(f.offset),fde_hex=readva(e,e.get_section_by_name('.eh_frame')['sh_addr']+f.offset,f['length']+4).hex(),
        caller_va='0x2a20e11',caller_hex=caller.hex(),calls=calls,branches=branches,instructions=len(ins))

def object_record(path):
    e=elf(path.read_bytes()); syms=e.get_section_by_name('.symtab'); sym=syms.get_symbol_by_name('collect_rewards')[0]
    sec=e.get_section(sym['st_shndx']); off=sym['st_value']; body=sec.data()[off:off+sym['st_size']]
    ins,branches=decode(body,0); rels=[]
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
            for r in s.iter_relocations():
                symbol=syms.get_symbol(r['r_info_sym']); name=symbol.name
                if not name and isinstance(symbol['st_shndx'],int): name=e.get_section(symbol['st_shndx']).name
                rels.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
    calls=[]
    for x in ins:
        if x.group(CS_GRP_CALL):
            matches=[r for r in rels if x.address<=r['offset']<x.address+x.size]
            assert len(matches)==1
            calls.append(dict(offset=x.address,relocation=matches[0]))
    return dict(size=len(body),body_hex=body.hex(),body_sha256=digest(body),relocations=rels,calls=calls,
        instructions=len(ins),branches=branches)

def fixtures():
    rng=random.Random(0x392244); cases=[]; vals=[0,1,2,3,(1<<64)-1,1<<64,(1<<128)-1]
    # Empty/exhausted, first and later underflow, high limbs, repeated gas, growth boundaries.
    for n in [0,1,2,3,4,5,7,8,9,16,17,33]:
        for start in sorted(set([0,n//2,n,n+1])):
            for previous in [0,1,(1<<64)-1]:
                rows=[(vals[i%7],vals[(i+3)%7],vals[(i+4)%7],vals[(i+5)%7],i*3) for i in range(n)]
                cases.append((5,previous,start,n,rows))
    cases.extend([
        (5,0,0,3,[(0,1<<64,0,0,0),(1,0,(1<<128)-1,0,(1<<64)-1),(2,0,(1<<128)-1,(1<<64)+1,(1<<64)-1)]),
        (0,0,0,1,[(0,(1<<128)-1,0,0,(1<<64)-1)]),
        (0,1,0,1,[(0,1,1,1,0)]),
    ])
    for i in range(1200):
        n=rng.randrange(1,45); start=rng.randrange(n+1); end=rng.randrange(start,n+1); gas=0; rows=[]
        for j in range(n):
            gas=min((1<<64)-1,gas+rng.randrange(1000))
            if i%7==0 and j==end-1: gas=0
            rows.append(tuple(rng.choice(vals) if i%2 else rng.getrandbits(128) for _ in range(4))+(gas,))
        cases.append((rng.getrandbits(64),rng.choice([0,1,(1<<64)-1]),start,end,rows))
    lines=[]; expected=[]
    for base,prev,start,end,rows in cases:
        lines.append(' '.join(format(v,'x') for v in [base,prev,start,end]+[v for row in rows for v in row]))
        out=[]
        for prefix,a,b,tip,cur in rows[start:end]:
            if cur<prev: out=None; break
            fee=max(0,(a if prefix==0 else b)-base)
            out.append(f'{(fee if prefix<2 else min(fee,tip)):x}:{cur-prev:x}'); prev=cur
        expected.append('panic' if out is None else ' '.join([str(len(out))]+out))
    return '\n'.join(lines)+'\n',expected

def run(args,**kw): return subprocess.run(args,check=True,text=True,capture_output=True,**kw).stdout

def main():
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        sha,name=line.split(None,1); assert digest((ROOT/name).read_bytes())==sha,name
    original=json.loads((P/'target.json').read_text(encoding="utf-8"))
    actual=target_record((ROOT/'artifacts/node/115/hl-node').read_bytes()); assert actual==original
    # Deep CFG rejection bypasses the image and body digests.
    body=bytes.fromhex(actual['body_hex']); controls=0
    for delta in [1,2,3]:
        b=bytearray(body); b[0x23:0x27]=(0x21c+delta).to_bytes(4,'little',signed=True)
        try: decode(b,START)
        except AssertionError: controls+=1
    assert controls==3
    data,expected=fixtures()
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='reward-collector-',dir=ROOT/'work') as td:
        tmp=pathlib.Path(td); results=[]
        for build in ['a','b']:
            obj=tmp/(build+'.o')
            run(['rustc',*FLAGS,'--crate-type=lib','--emit=obj','candidate.rs','-o',str(obj)],cwd=P)
            results.append(object_record(obj))
        assert results[0]==results[1]
        run(['rustc',*FLAGS,'checks.rs','-o',str(tmp/'checks')],cwd=P)
        output=run([str(tmp/'checks')],input=data).splitlines(); assert output==expected
        mutations=[('tx.prefix < 2','tx.prefix < 3'),('cap.saturating_sub(*input.base as u128)','cap.wrapping_sub(*input.base as u128)'),('current - input.previous','current.wrapping_sub(input.previous)'),('input.index >= input.end','input.index + 1 >= input.end')]
        rejected=[]
        for i,(old,new) in enumerate(mutations):
            d=tmp/str(i); d.mkdir(); source=(P/'candidate.rs').read_text(encoding="utf-8"); assert old in source
            (d/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8"); (d/'checks.rs').write_bytes((P/'checks.rs').read_bytes())
            run(['rustc',*FLAGS,'checks.rs','-o',str(d/'checks')],cwd=d)
            got=run([str(d/'checks')],input=data).splitlines(); assert got!=expected
            rejected.append(sum(a!=b for a,b in zip(got,expected)))
        source=results[0]; target=bytes.fromhex(actual['body_hex']); candidate=bytes.fromhex(source['body_hex'])
        report=dict(compiler=run(['rustc','-Vv']).strip(),flags=FLAGS,source=source,
            target_size=len(target),source_size=len(candidate),raw_equal=target==candidate,
            comparison_mode='extent-mismatch',normalization_masks=[],cfg_corruptions_rejected=controls,
            vectors=len(expected),panic_vectors=expected.count('panic'),fixture_sha256=digest(data.encode()),
            mutation_changed_cases=rejected,two_builds_equal=True)
        frozen=json.loads((P/'comparison.json').read_text(encoding="utf-8")); assert report==frozen
        print(json.dumps({k:v for k,v in report.items() if k not in ['source','compiler','flags']},indent=2))
if __name__=='__main__': main()
