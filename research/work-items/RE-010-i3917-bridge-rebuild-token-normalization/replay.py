#!/usr/bin/env python3
"""Static #115 evidence and independently authored Rust checks; no target execution."""
import hashlib, importlib.util, io, json, random, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker32-token-normalization'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, **kw): return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True, **kw).stdout

def main():
    WORK.mkdir(parents=True, exist_ok=True)
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    rec = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    assert sha(data) == PIN == rec['target_sha256']
    spec = importlib.util.spec_from_file_location('evidence_support', ROOT / 'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    image = h.Image(data); _, fdes = h.eh_frame_records(data, image.sections)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    asm = []; controls = 0
    for f in rec['functions']:
        assert f['fde'] in fdes
        body = image.get(f['start'], f['end']-f['start'])
        assert sha(body) == f['sha256']
        ins = list(md.disasm(body, f['start']))
        assert sum(i.size for i in ins) == len(body)
        edges = [{'at':i.address,'bytes':i.bytes.hex(),'mnemonic':i.mnemonic,'operand':i.op_str} for i in ins if i.mnemonic.startswith('j') or i.mnemonic=='call']
        assert edges == f['edges']
        asm += [f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]
        # Every byte, including immediate/displacement bytes, is authenticated.
        for j in range(len(body)):
            altered = bytearray(body); altered[j] ^= 1
            assert sha(altered) != f['sha256']; controls += 1
        assert sha(body[:-1]) != f['sha256']; controls += 1
    assert '\n'.join(asm)+'\n' == (HERE/'observations.asm').read_text(encoding="utf-8")
    tables = []
    for t in rec['tables']:
        b = bytes.fromhex(t['hex']); assert image.get(t['base'],len(b)) == b
        decoded = [t['base']+v for v in struct.unpack('<'+'i'*(len(b)//4),b)]
        assert decoded == t['targets']; tables.append(dict(enumerate(decoded,t['tag_bias'])))
        for j in range(0,len(b),4):
            changed=bytearray(b); changed[j] ^= 1
            assert changed != b; controls += 1
    assert rec['caller_fde'] in fdes
    for c in rec['callers']:
        b=bytes.fromhex(c['hex']); assert image.get(c['at'],len(b)) == b
        assert c['at']+5+struct.unpack('<i',b[1:])[0] == c['target']
    # Static table/control-flow oracle, not instruction emulation. The two
    # predicate tables have distinct recursion call targets but equal semantics.
    def dynamic(t, which=0):
        tag, payload=t
        dest=tables[which].get(tag, (0x169dab4,0x169db54)[which])
        if dest in (0x169dab2,0x169db52): return True
        if dest in (0x169dab4,0x169db54): return False
        callee=1 if dest in (0x169dabc,0x169db5c) else 0
        return any(dynamic(c,callee) for c in payload)
    def norm(t):
        tag,payload=t; dest=tables[2][tag]
        if dest==0x169dce3: return '0:1'
        if dest in (0x169ddb9,0x169dd62):
            if payload > (1<<64)-32: return 'LengthRoundingOverflow'
            words=((payload+31)>>5)&0xffffffff
            if dest==0x169dd62:
                if words==0xffffffff: return 'DynamicWordCountOverflow'
                return f'2:{words+1}'
            return f'0:{words}'
        children=[]
        for child in payload:
            value=norm(child)
            if value.endswith('Overflow'): return value
            children.append(value)
        cls=4 if dest==0x169dd95 else (3 if any(dynamic(c,0 if tag==9 else 1) for c in payload) else 1)
        return f'{cls}['+','.join(children)+']'
    def wire(t):
        tag,p=t
        if tag in (1,2,6): return f'{tag} {p}'
        if tag>=7: return f'{tag} {len(p)} '+ ' '.join(wire(c) for c in p)
        return str(tag)
    lens=[0,1,17,31,32,33,63,64,65, ((1<<32)-1)*32-32, ((1<<32)-1)*32-31, ((1<<32)-1)*32, (1<<32)*32, (1<<64)-32, (1<<64)-31, (1<<64)-1]
    cases=[(i,0) for i in (0,3,4,5)] + [(i,n) for i in (1,2,6) for n in lens]
    leaves=cases[:]
    for tag in (7,8,9):
        cases.append((tag,[]))
        cases += [(tag,[x]) for x in leaves]
        cases += [(tag,[(0,0),x,(4,0)]) for x in leaves]
        for inner in (7,8,9): cases += [(tag,[(inner,[])]), (tag,[(inner,[(2,0)])])]
    # Error precedence: all child normalization precedes group classification.
    cases += [(g,[(2,((1<<32)-1)*32),(1,(1<<64)-1)]) for g in (7,8,9)]
    cases += [(g,[(1,(1<<64)-1),(2,((1<<32)-1)*32)]) for g in (7,8,9)]
    rng=random.Random(3917115)
    def tree(depth):
        if depth==0 or rng.randrange(3)==0:return rng.choice(leaves)
        return (rng.randrange(7,10),[tree(depth-1) for _ in range(rng.randrange(5))])
    cases += [tree(4) for _ in range(1500)]
    inputs='\n'.join(map(wire,cases))+'\n'
    expected=[f'{int(dynamic(t))} {norm(t)}' for t in cases]
    assert all(dynamic(t,0)==dynamic(t,1) for t in cases)
    source=HERE/'harness.rs'
    base=['rustc','--edition=2021','--crate-name','node115_bridge_word_flatten','--crate-type','rlib','-C','opt-level=3','-C','overflow-checks=yes']
    for i in (1,2):
        run(base+[str(source),'--emit=link,obj','--out-dir',str(WORK/f'build{i}')])
    obj=(WORK/'build1/node115_bridge_word_flatten.o').read_bytes()
    assert obj==(WORK/'build2/node115_bridge_word_flatten.o').read_bytes()
    def execute(lib, name):
        exe=WORK/name
        run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'driver.rs'),'--extern',f'node115_bridge_word_flatten={lib}','-o',str(exe)])
        return run([str(exe)],input=inputs).splitlines()
    output=execute(WORK/'build1/libnode115_bridge_word_flatten.rlib','driver')
    assert output==expected
    # Source mutation controls prove the fixture corpus distinguishes recovered
    # branches and order, beyond checking the immutable target digest.
    original=(ROOT/'src/node115-bridge-word-flatten/src/token_shape.rs').read_text(encoding="utf-8")
    mutants=[('Self::FixedBytes(_)', 'Self::Bytes(_)'),
             ('children.iter().any(Self::is_dynamic)', 'children.iter().all(Self::is_dynamic)'),
             ('len.checked_add(31)', 'len.checked_add(32)'),
             ('.map(Self::normalize)', '.rev().map(Self::normalize)')]
    killed=[]
    for i,(before,after) in enumerate(mutants):
        assert before in original, before
        directory=WORK/f'mutant{i}'; directory.mkdir(exist_ok=True)
        (directory/'lib.rs').write_text(source.read_text(encoding="utf-8").replace('#[path = \"../../../src/node115-bridge-word-flatten/src/token_shape.rs\"]\n', ''), encoding="utf-8")
        (directory/'token_shape.rs').write_text(original.replace(before,after), encoding="utf-8")
        run(base+[str(directory/'lib.rs'),'--out-dir',str(directory)])
        result=execute(directory/'libnode115_bridge_word_flatten.rlib',f'driver-mutant{i}')
        count=sum(a!=b for a,b in zip(result,expected)); assert count>0
        killed.append(count)
    e=ELFFile(io.BytesIO(obj)); symbols=e.get_section_by_name('.symtab')
    bodies=[]; fresh=[]
    for sym in symbols.iter_symbols():
        if 'TokenShape' in sym.name and ('is_dynamic' in sym.name or 'normalize' in sym.name) and sym['st_size']:
            s=e.get_section(sym['st_shndx']); b=s.data()[sym['st_value']:sym['st_value']+sym['st_size']]
            fresh.append(b.hex())
            relocations=[]
            for rs in e.iter_sections():
                if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
                    syms=e.get_section(rs['sh_link'])
                    for rel in rs.iter_relocations():
                        relocations.append({'offset':rel['r_offset'],'type':rel['r_info_type'],'addend':rel['r_addend'],'symbol':syms.get_symbol(rel['r_info_sym']).name})
            bodies.append({'symbol':sym.name,'length':len(b),'sha256':sha(b),'relocations':relocations})
    assert len(bodies)==2
    assert '\n'.join(fresh)+'\n' == (HERE/'fresh.hex').read_text(encoding="utf-8")
    summary={'target_sha256':PIN,'target_extents':[f['end']-f['start'] for f in rec['functions']], 'static_integrity_controls':controls,'fixtures':len(cases),'fixture_sha256':sha(inputs.encode()),'expected_sha256':sha(('\n'.join(expected)+'\n').encode()),'source_mutants_rejected':killed,'two_fresh_objects_equal':True,'object_sha256':sha(obj),'compiled_helpers':bodies,'raw_identity':'not claimed; semantic enum and error ABI differ; no relocation normalization applied','rustc':run(['rustc','--version']).strip()}
    (WORK/'results.json').write_text(json.dumps(summary,indent=2)+'\n', encoding="utf-8")
    print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
