#!/usr/bin/env python3
"""Static #115 comparison and offline execution of newly authored Rust only."""
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = 'src/node115-validator-unregister/physical_removal.rs'
sha = lambda b: hashlib.sha256(b).hexdigest()
record = '--record' in sys.argv
assert set(sys.argv[1:]) <= {'--record'}
inputs = json.loads((HERE / 'inputs.json').read_text(encoding="utf-8"))
for path, digest in inputs.items():
    assert sha((ROOT / path).read_bytes()) == digest, path
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha(binary) == PIN, 'target digest mismatch'
target = ELFFile(io.BytesIO(binary))
fdes = {r['start']: r for r in fde_extents(binary)[1]}
def read(a, n):
    for seg in target.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= a and a + n <= seg['p_vaddr'] + seg['p_filesz']:
            off = seg['p_offset'] + a - seg['p_vaddr']
            return binary[off:off+n], off
    raise AssertionError(hex(a))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# Pin just the precise records reviewed at selection; replay does not depend
# on mutable catalogue/registry files or any historical Git object.
prior = json.loads((HERE / 'focused-records.json').read_text(encoding="utf-8"))
assert prior['target_sha256'] == PIN
bounds = {r['start']: r['end'] for r in prior['windows']}
assert bounds == {0x4562050:0x4562184, 0x4562190:0x456226a,
                  0x4577ce0:0x4577f16, 0x4575f60:0x4576256}
static = []
original = []
for start, end in sorted(bounds.items()):
    assert fdes[start]['end'] == end and fdes[start]['lsda'] is None
    body, off = read(start, end-start)
    assert sha(body) == next(r['target_body_sha256'] for r in prior['windows'] if r['start']==start)
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    boundaries = {i.address for i in ins}
    edges = []
    for i in ins:
        original.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
        if (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < end:
                assert dest in boundaries
            edges.append([hex(i.address), i.mnemonic, hex(dest)])
    static.append(dict(start=start,end=end,file_offset=off,sha256=sha(body),
                       fde=fdes[start],instructions=len(ins),direct_edges=edges))
caller = fdes[0x3c3d480]
assert caller['end'] == 0x3c3f412
caller_body, _ = read(caller['start'], caller['end']-caller['start'])
caller_ins = list(md.disasm(caller_body, caller['start']))
xrefs = []
for i in caller_ins:
    if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in [0x4562050, 0x4562190]:
        xrefs.append([hex(i.address), hex(i.operands[0].imm), i.bytes.hex()])
assert xrefs == [['0x3c3e2b9','0x4562050','e8923d9200'], ['0x3c3e5d7','0x4562190','e8b43b9200']], xrefs
# memmove is an external dynamic import, not an internal callee identity claim.
dyn = target.get_section_by_name('.rela.dyn')
syms = target.get_section(dyn['sh_link'])
slot = [r for r in dyn.iter_relocations() if r['r_offset'] == 0x64df568]
assert len(slot)==1 and slot[0]['r_info_type']==6
assert syms.get_symbol(slot[0]['r_info_sym']).name == 'memmove'

flags = ['--edition=2021','--crate-type=rlib','--crate-name=physical_removal_probe',
         '-C','opt-level=3','-C','overflow-checks=yes','--emit=obj']
rust = ['rustc','+1.95.0']
version = subprocess.check_output(rust+['-Vv'],text=True).strip()
assert version.startswith('rustc 1.95.0')
work = ROOT / 'work' / 'worker36-physical-removal'
work.mkdir(parents=True,exist_ok=True)

def command(args):
    result = subprocess.run(args,capture_output=True,text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout

def accepted(code, body, rels, start):
    if len(code)!=len(body): return False
    mask = {j for r in rels for j in range(r['offset'],r['offset']+4)}
    if any(a!=b for j,(a,b) in enumerate(zip(code,body)) if j not in mask): return False
    for r in rels:
        if r['addend'] != -4: return False
        dest = start+r['offset']+struct.unpack_from('<i',body,r['offset'])[0]-r['addend']
        if dest != r['bound_target']: return False
    return True

def compare(obj):
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    table = list(elf.iter_sections())
    mapped = {}
    for token,start in [('remove_row112',0x4562050),('remove_row48',0x4562190)]:
        candidates = [i for i,s in enumerate(table) if s.name.startswith('.text.') and token in s.name]
        assert len(candidates)==1
        mapped[candidates[0]]=start
    def rels_for(index):
        relsecs=[s for s in table if s['sh_type']=='SHT_RELA' and s['sh_info']==index]
        assert len(relsecs)==1
        symtab=elf.get_section(relsecs[0]['sh_link'])
        out=[]
        for r in relsecs[0].iter_relocations():
            symbol=symtab.get_symbol(r['r_info_sym'])
            section=symbol['st_shndx']
            out.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],
                            symbol=symbol.name or table[section].name, section=section,
                            symbol_value=symbol['st_value']))
        return out
    # Follow actual removal relocation symbols, not a byte search or length match.
    for idx,start in list(mapped.items()):
        rels=rels_for(idx)
        assert len(rels)==1 and rels[0]['kind']==4 and rels[0]['symbol_value']==0
        child=rels[0]['section']
        assert '9wrap_copy' in table[child].name
        mapped[child]=0x4577ce0 if start==0x4562050 else 0x4575f60
    assert len(mapped)==4
    records=[]
    for idx,start in sorted(mapped.items(),key=lambda p:p[1]):
        code=table[idx].data()
        body,_=read(start,bounds[start]-start)
        rels=rels_for(idx)
        for r in rels:
            if r['kind']==4:
                r['bound_target']=mapped[r['section']]
            else:
                assert r['kind']==9 and r['symbol']=='memmove' and r['section']=='SHN_UNDEF'
                r['bound_target']=0x64df568
            del r['section']
        assert accepted(code,body,rels,start),(hex(start),len(code),len(body))
        mask={j for r in rels for j in range(r['offset'],r['offset']+4)}
        byte_controls=0
        for j in range(len(body)):
            if j in mask: continue
            changed=bytearray(body); changed[j]^=1
            assert not accepted(code,changed,rels,start)
            byte_controls+=1
        for r in rels:
            changed=bytearray(body); changed[r['offset']]^=1
            assert not accepted(code,changed,rels,start)
            changed_rels=[dict(x) for x in rels]
            changed_rels[rels.index(r)]['addend']=-3
            assert not accepted(code,body,changed_rels,start)
        assert not accepted(code[:-1],body,rels,start)
        assert not accepted(code+b'\x00',body,rels,start)
        records.append(dict(start=start,end=bounds[start],symbol=table[idx].name,
            source_hex=code.hex(),source_sha256=sha(code),target_sha256=sha(body),
            raw_equal_bytes=sum(a==b for a,b in zip(code,body)),length=len(body),
            nonrelocation_equal=len(body)-len(mask),relocations=rels,
            corruption_controls=byte_controls,redirected_operands=len(rels),
            wrong_addends=len(rels),extent_controls=2))
    return records

source=(ROOT / SOURCE).read_text(encoding="utf-8")
mutations=[
 ('ties','if suffix >= index {','if suffix > index {'),
 ('prefix_order','(0..index).rev()','0..index'),
 ('suffix_copy','rows[slot(i)] = rows[slot(i + 1)];','rows[slot(i)] = rows[slot(i)];'),
 ('head_commit','header[2] = if head + 1 == capacity { 0 } else { head + 1 } as u64;','header[2] = head as u64;'),
 ('length_commit','header[3] -= 1;','header[3] = header[3];'),
 ('short_output','*output = removed;','output[..N-1].copy_from_slice(&removed[..N-1]);'),
 ('wrong_niche','output, 44, &[2]','output, 44, &[1]'),
 ('miss_clobber','output[niche..niche + none.len()].copy_from_slice(none);','output.fill(0); output[niche..niche + none.len()].copy_from_slice(none);'),
]
builds=[]; outputs=[]; negatives=[]
with tempfile.TemporaryDirectory(dir=work,prefix='replay-') as tmp:
    tmp=Path(tmp)
    for attempt in range(2):
        d=tmp/str(attempt);d.mkdir()
        obj=d/'probe.o'
        command(rust+flags+[str(HERE/'compiler_probe.rs'),'-o',str(obj)])
        builds.append(compare(obj))
        (d/'physical_removal.rs').write_text(source, encoding="utf-8")
        shutil.copyfile(HERE/'checks.rs',d/'checks.rs')
        command(rust+['--edition=2021','-C','opt-level=3','-C','codegen-units=2',str(d/'checks.rs'),'-o',str(d/'checks')])
        outputs.append(command([str(d/'checks')]))
    assert builds[0]==builds[1] and outputs[0]==outputs[1]
    for name,old,new in mutations:
        assert source.count(old)==1,(name,old)
        d=tmp/name;d.mkdir()
        (d/'physical_removal.rs').write_text(source.replace(old,new), encoding="utf-8")
        shutil.copyfile(HERE/'checks.rs',d/'checks.rs')
        command(rust+['--edition=2021','-C','opt-level=3','-C','codegen-units=2',str(d/'checks.rs'),'-o',str(d/'checks')])
        result=subprocess.run([str(d/'checks')],capture_output=True,text=True)
        assert result.returncode==101,(name,result.returncode)
        assert 'assertion' in result.stderr
        # Retain full diagnostics in ignored work; use path-independent summary.
        (work/(name+'.stderr')).write_text(result.stderr, encoding="utf-8")
        negatives.append(dict(mutation=name,returncode=result.returncode,assertion_failed=True))
report=dict(target_sha256=PIN,rustc=version,capstone=cs.__version__,pyelftools=elftools.__version__,
            flags=flags,static=static,caller_fde=caller,caller_sha256=sha(caller_body),xrefs=xrefs,
            memmove=dict(slot=0x64df568,relocation='R_X86_64_GLOB_DAT',symbol='memmove'),
            comparisons=builds[0],positive_output=outputs[0],source_mutations=negatives,
            two_compiler_builds_equal=True,two_test_runs_equal=True)
encoded=json.dumps(report,indent=2)+'\n'
original='\n'.join(original)+'\n'
if record:
    (HERE/'results.json').write_text(encoded, encoding="utf-8")
    (HERE/'original.tsv').write_text(original, encoding="utf-8")
else:
    assert (HERE/'results.json').read_text(encoding="utf-8")==encoded,'results changed'
    assert (HERE/'original.tsv').read_text(encoding="utf-8")==original,'original decode changed'
print(outputs[0].strip())
for r in builds[0]:
    print(f"{r['start']:#x}: raw {r['raw_equal_bytes']}/{r['length']}; nonrelocation {r['nonrelocation_equal']}/{r['nonrelocation_equal']}; actual relocations={len(r['relocations'])}")
print('Two builds agree; all static, relocation, extent and eight compiled mutation controls passed.')
