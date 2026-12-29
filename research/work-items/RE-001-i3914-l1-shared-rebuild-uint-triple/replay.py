#!/usr/bin/env python3
"""Static target inspection and fresh compilation of authored code only."""
import copy, hashlib, io, json, os, re, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x44e6af0,0x44e6c34

def need(v,label):
    if not v: raise AssertionError(label)
def sha(v):return hashlib.sha256(v).hexdigest()
def run(args,**kw):subprocess.run(args,check=True,**kw)
def va(e,a,n):
    off=list(e.address_offsets(a,n));need(len(off)==1,'unique VA');e.stream.seek(off[0]);return e.stream.read(n)
def symbol_name(e,rel,r):
    sym=e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
    return sym.name or e.get_section(sym['st_shndx']).name

def extract(directory):
    found=[]
    for p in directory.glob('release/deps/driver*.o'):
        with p.open('rb') as f:
            if f.read(4)!=b'\x7fELF':continue
            f.seek(0);e=ELFFile(f);s=e.get_section_by_name('.text.uint_triple')
            if s is None:continue
            rel=e.get_section_by_name('.rela'+s.name)
            rows=[dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=symbol_name(e,rel,r)) for r in rel.iter_relocations()]
            found.append(dict(hex=s.data().hex(),sha256=sha(s.data()),length=len(s.data()),relocations=rows))
    need(len(found)==1,'one fresh complete compiler function');return found[0]
def reject(fn):
    try:fn()
    except AssertionError:return
    raise AssertionError('control survived')
def inspect():
    data=(R/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==SHA,'artifact digest')
    e=ELFFile(io.BytesIO(data));fde={r['start']:r for r in eh_frame_records(data,sections(data))[1]}
    need(fde[START]['end']==END,'adapter FDE')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    raw=va(e,START,END-START);ins=list(md.disasm(raw,START));need(sum(i.size for i in ins)==len(raw),'complete decode')
    boundaries={i.address for i in ins};edges=[];calls=[];rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            need(i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm in boundaries,'internal CFG');edges.append([hex(i.address),hex(i.operands[0].imm)])
        if i.mnemonic=='call':
            row=dict(site=hex(i.address),instruction=i.bytes.hex(),operand=i.op_str)
            if i.operands[0].type==capstone.CS_OP_IMM:row['target']=hex(i.operands[0].imm)
            else:
                slot=i.address+i.size+i.disp;rr=rel[slot];row.update(slot=hex(slot),relocation=rr['r_info_type'],target=hex(rr['r_addend']))
            calls.append(row)
    caller_start,caller_end=0x421dc00,0x421e171
    need(fde[caller_start]['end']==caller_end,'caller FDE')
    caller=va(e,caller_start,caller_end-caller_start)
    xrefs=[hex(i.address) for i in md.disasm(caller,caller_start) if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==START]
    need(xrefs==['0x421dd15'],'caller xref')
    # Original numeric tokens, argument order and encoder count.
    anchors={0x44e6b1a:('mov','rax, qword ptr [r15]'),0x44e6b2c:('mov','rcx, qword ptr [r15 + 8]'),0x44e6b3c:('mov','rdx, qword ptr [r15 + 0x10]'),0x44e6b4c:('mov','byte ptr [rbx], 4'),0x44e6b53:('mov','byte ptr [rbx + 0x28], 4'),0x44e6b5b:('mov','byte ptr [rbx + 0x50], 4'),0x44e6b7a:('mov','edx, 3')}
    decoded={i.address:(i.mnemonic,i.op_str) for i in ins}
    for a,want in anchors.items():need(decoded[a]==want,'anchor '+hex(a))
    return dict(target_sha256=SHA,start=hex(START),end=hex(END),fde=hex(fde[START]['fde']),body_sha256=sha(raw),hex=raw.hex(),branches=edges,calls=calls,caller=dict(start=hex(caller_start),end=hex(caller_end),sha256=sha(caller),xrefs=xrefs)), '\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
def comparison(source,target):
    a,b=bytes.fromhex(source['hex']),bytes.fromhex(target['hex'])
    mask={i for r in source['relocations'] for i in range(r['offset'],r['offset']+4)}
    diffs=[i for i,(x,y) in enumerate(zip(a,b)) if x!=y and i not in mask] if len(a)==len(b) else None
    return dict(source_length=len(a),target_length=len(b),raw_equal=a==b,nonrelocation_mismatches=diffs,normalized_equal=diffs==[],relocation_bytes=len(mask),aligned_credit=0)
def canonical(record):
    record=copy.deepcopy(record)
    # Rust crate-disambiguator hashes change with absolute Cargo package paths.
    # Preserve full symbols in raw records; normalize only the exact local suffix.
    for row in record['source']['relocations']:
        if 'candidate' in row['symbol']:
            row['symbol']=re.sub(r'17h[0-9a-f]{16}E$', '17h<crate-hash>E', row['symbol'])
    for row in record['bindings']:
        if 'candidate' in row['source_symbol']:
            row['source_symbol']=re.sub(r'17h[0-9a-f]{16}E$', '17h<crate-hash>E', row['source_symbol'])
    return record

def main():
    record='--record' in sys.argv
    if not record:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,path=line.split('  ',1)
            need(sha((R/path).read_bytes())==digest,'manifest '+path)
    for line in (P/'DEPENDENCIES.sha256').read_text(encoding="utf-8").splitlines():
        digest,path=line.split('  ',1)
        need(sha((R/path).read_bytes())==digest,'dependency '+path)
    (R/'work').mkdir(exist_ok=True)
    out=Path(os.environ.get('UINT_TRIPLE_BUILD',str(R/'work/uint-triple-cargo')))
    env=dict(os.environ,CARGO_BUILD_JOBS='2',RUSTFLAGS='-C save-temps')
    run(['cargo','build','--offline','--locked','--release','--manifest-path',str(P/'Cargo.toml'),'--target-dir',str(out)],env=env)
    for profile in [[],['-O']]:
        exe=out/('tests-release' if profile else 'tests-debug')
        run(['rustc','--edition=2021','--test',str(P/'candidate.rs'),*profile,'-o',str(exe)])
        run([str(exe)])
    target,asm=inspect();source=extract(out)
    stats=comparison(source,target)
    need(stats['normalized_equal'] and stats['source_length']==324,'whole adapter instructions')
    need([(r['offset'],r['kind'],r['addend']) for r in source['relocations']]==[(o,k,-4) for o,k in [(26,9),(151,9),(190,4),(211,9),(244,9),(257,4),(265,9),(285,4),(306,9),(314,4),(320,9)]],'relocation fields')
    bindings=[]
    for rel,call in zip(source['relocations'],target['calls']):
        need(START+rel['offset']+4==int(call['site'],16)+len(bytes.fromhex(call['instruction'])),'operand at call end')
        bindings.append(dict(offset=rel['offset'],source_symbol=rel['symbol'],target=call['target'],closed=False))
    result=dict(target=target,source=source,comparison=stats,bindings=bindings)
    if record:
        (P/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text(asm, encoding="utf-8")
    else:need(canonical(result)==canonical(json.loads((P/'records.json').read_text(encoding="utf-8"))),'fresh evidence equals recorded evidence')
    (out/'replay-records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    # Comparator integrity: cannot pass merely by reproducing a predeclared mismatch.
    baseline=json.loads((P/'records.json').read_text(encoding="utf-8"))
    for field in ['hex','sha256','length','relocations']:
        bad=copy.deepcopy(result)
        if field=='hex':bad['source'][field]='00'+bad['source'][field][2:]
        elif field=='sha256':bad['source'][field]='0'*64
        elif field=='length':bad['source'][field]+=1
        else:bad['source'][field]=bad['source'][field][1:]
        reject(lambda:need(canonical(bad)==canonical(baseline),'corrupt source'))
    for field in ['target_sha256','end','calls']:
        bad=copy.deepcopy(result);bad['target'][field]=None
        reject(lambda:need(canonical(bad)==canonical(baseline),'corrupt target'))
    bad=copy.deepcopy(result);bad['source']['relocations'][1]['symbol']=bad['source']['relocations'][1]['symbol'].replace('encode','wrongx')
    reject(lambda:need(canonical(bad)==canonical(baseline),'wrong local callee'))
    # Each semantic mutation must compile, then fail an authored boundary/layout test.
    original=(P/'candidate.rs').read_text(encoding="utf-8")
    mutations=[('limbs(input[0])','limbs(input[1])'),('a[0]=x','a[1]=x'),('limbs.iter().rev()','limbs.iter()'),('limb.to_be_bytes()','limb.to_le_bytes()')]
    with tempfile.TemporaryDirectory(dir=R/'work',prefix='uint-mutants-') as temp:
        temp=Path(temp)
        for i,(old,new) in enumerate(mutations):
            need(original.count(old)==1,'unique mutant anchor')
            src=temp/f'm{i}.rs';src.write_text(original.replace(old,new), encoding="utf-8");exe=temp/f'm{i}'
            run(['rustc','--edition=2021','--test',str(src),'-o',str(exe)])
            checked=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            need(checked.returncode==101 and b'FAILED' in checked.stdout,'compiled semantic mutant rejected')
    print(json.dumps(result['comparison'],sort_keys=True));print('4 Rust tests x 2 profiles; 8 evidence controls; 4 compiled semantic mutants PASS')
if __name__=='__main__':main()
