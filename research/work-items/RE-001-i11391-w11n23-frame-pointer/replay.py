#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 frame-pointer experiment; only independent Rust is compiled."""
import hashlib, importlib.util, io, json, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P=Path(__file__).resolve().parent
ROOT=P.parents[2]
assert Path.cwd()==ROOT, 'run from repository root'
SCR=P/'.scratch'; SCR.mkdir(exist_ok=True)
READER=ROOT/'research/work-items/RE-007-node115-risk-mark-collect/verify.py'
spec=importlib.util.spec_from_file_location('target_reader',READER)
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
t=m.Target()
md=Cs(CS_ARCH_X86,CS_MODE_64)
def digest(b): return hashlib.sha256(b).hexdigest()
def decode(b,va=0):
    ins=list(md.disasm(b,va))
    assert sum(i.size for i in ins)==len(b), 'incomplete decode'
    return ins
def frame(b):
    # Deliberately narrow: compiler's canonical frame setup in first 8 instructions.
    return any(i.mnemonic=='mov' and i.op_str=='rbp, rsp' for i in decode(b)[:8])
def run(args):
    r=subprocess.run(args,cwd=ROOT,text=True,capture_output=True)
    assert r.returncode==0,(args,r.stdout,r.stderr)
    return r.stdout+r.stderr

def functions(path):
    e=ELFFile(io.BytesIO(path.read_bytes())); out={}
    for s in e.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type']=='STT_FUNC' and any(n in s.name for n in ['user_net_ntl','user_free_ntl','user_net_less_reserve']):
            sec=e.get_section(s['st_shndx']); body=sec.data()[s['st_value']:s['st_value']+s['st_size']]
            name=next(n for n in ['user_net_ntl','user_free_ntl','user_net_less_reserve'] if n in s.name)
            relocs=[]
            for rs in e.iter_sections():
                if isinstance(rs,RelocationSection) and rs['sh_info']==s['st_shndx']:
                    for r in rs.iter_relocations():
                        off=r['r_offset']-s['st_value']
                        if 0<=off<len(body):
                            assert r['r_info_type'] in [2,4,9,41,42],r
                            assert off+4<=len(body)
                            symbol=e.get_section(rs['sh_link']).get_symbol(r['r_info_sym']).name
                            relocs.append({'offset':off,'size':4,'type':r['r_info_type'],'symbol':symbol,'addend':r['r_addend']})
            out[name]=(body,relocs)
    assert len(out)==3
    return out

assert run(['rustc','--version']).startswith('rustc 1.95.0 (59807616e')
result={'target_sha256':m.TARGET_SHA256,'tools':{x:run(args).strip() for x,args in [('rustc',['rustc','-vV']),('objdump',['objdump','--version']),('python',['python3','--version'])]},'reader_sha256':digest(READER.read_bytes()),'sources':{x:digest((P/x).read_bytes()) for x in ['readers.rs','opaque.rs']},'builds':[],'targets':{},'controls':{}}
selected={'user_net_ntl':0x4479470,'user_free_ntl':0x446bdd0,'user_net_less_reserve':0x447c3b0,'uncovered_holdout':0x447ebf0}
bodies={}
for name,va in selected.items():
    n=t.fde_extent(va); b=t.read(va,n); bodies[name]=b
    ins=decode(b,va)
    result['targets'][name]={'va':hex(va),'end':hex(va+n),'length':n,'sha256':digest(b),'hex':b.hex(),'canonical_frame':frame(b),'rbp_writes':[{'va':hex(i.address),'instruction':i.mnemonic+' '+i.op_str} for i in ins if i.op_str.startswith(('rbp,','ebp,'))]}
    assert not frame(b)
# Freeze holdout assertion before compiling; its complete original extent is never tuned.
assert t.fde_extent(0x447ebf0)==500
assert any(i.address==0x447eccf and i.mnemonic=='mov' and i.op_str=='rbp, rax' for i in decode(bodies['uncovered_holdout'],0x447ebf0))
flags=['--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','-C','lto=off','-C','panic=unwind','-C','target-cpu=x86-64','-C','relocation-model=pic','-C','debuginfo=0']
for mode in ['no','yes']:
    previous=None
    for repeat in range(2):
        dep=SCR/'libopaque.rlib'; obj=SCR/'readers.o'
        commands=[['rustc',str(P.relative_to(ROOT)/'opaque.rs'),'--crate-name','opaque','--crate-type=rlib',*flags,'-C','force-frame-pointers='+mode,'-o',str(dep.relative_to(ROOT))],['rustc',str(P.relative_to(ROOT)/'readers.rs'),'--crate-name','readers','--crate-type=lib','--emit=obj',*flags,'-C','force-frame-pointers='+mode,'--extern','opaque='+str(dep.relative_to(ROOT)),'-o',str(obj.relative_to(ROOT))]]
        for cmd in commands: run(cmd)
        fs=functions(obj)
        assert previous is None or previous==fs, 'nonrepeatable function bytes'
        previous=fs
        row={'mode':mode,'repeat':repeat,'commands':commands,'object_sha256':digest(obj.read_bytes()),'functions':{}}
        for name,(b,relocs) in fs.items():
            assert frame(b)==(mode=='yes')
            ref=bodies[name]
            mask={i for r in relocs for i in range(r['offset'],r['offset']+4)}
            normalized=len(b)==len(ref) and all(a==c for i,(a,c) in enumerate(zip(b,ref)) if i not in mask)
            rejected=0
            if normalized:
                def equal(candidate):
                    return len(candidate)==len(ref) and all(a==c for i,(a,c) in enumerate(zip(candidate,ref)) if i not in mask)
                assert equal(b)
                assert not equal(b[:-1]) and not equal(b+b'\x90')
                for i in range(len(b)):
                    if i not in mask:
                        for bit in range(8):
                            altered=bytearray(b); altered[i]^=1<<bit
                            assert not equal(altered)
                            rejected+=1
            row['functions'][name]={'unmasked_bit_mutations_rejected':rejected,'relocations':relocs,'relocation_mask_equal':normalized,'length':len(b),'sha256':digest(b),'hex':b.hex(),'canonical_frame':frame(b),'target_raw_equal':b==ref,'same_extent':len(b)==len(ref),'aligned_equal_bytes':sum(a==c for a,c in zip(b,ref)) if len(b)==len(ref) else None}
        result['builds'].append(row)
testcmd=['rustc',str(P.relative_to(ROOT)/'readers.rs'),'--test','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','--extern','opaque='+str((SCR/'libopaque.rlib').relative_to(ROOT)),'-o',str((SCR/'tests').relative_to(ROOT))]
run(testcmd)
testlog=run([str(SCR/'tests'),'--test-threads=1'])
# Timing is intentionally omitted from deterministic measurements.
assert '3 passed; 0 failed' in testlog
result['arithmetic_tests']={'command':testcmd,'passed':3}
# Positive and negative controls for a structural predicate, not a byte identity mask.
assert frame(bytes.fromhex('554889e55dc3'))
assert not frame(bytes.fromhex('554889c55dc3'))  # saved rbp receiving a value
assert not frame(bytes.fromhex('534883ec084883c4085bc3'))
for b in [bytes.fromhex('554889'),bytes.fromhex('0f')]:
    try: decode(b)
    except AssertionError: pass
    else: raise AssertionError('truncation not rejected')
try: t.fde_extent(0x447ebf1)
except ValueError: pass
else: raise AssertionError('interior FDE accepted')
assert digest(t.read(0x447ebf0,500))!=digest(t.read(0x447ebf0,499))
result['controls']={'canonical_setup_positive':True,'saved_general_rbp_negative':True,'no_rbp_negative':True,'truncated_decodes_rejected':2,'interior_fde_rejected':True,'extent_hash_rejected':True,'repeated_build_pairs':2,'arithmetic_boundary_tests':3}
text=json.dumps(result,indent=2,sort_keys=True)+'\n'
if '--write' in sys.argv: (P/'measurements.json').write_text(text, encoding="utf-8")
else: assert json.loads((P/'measurements.json').read_text(encoding="utf-8"))==result,'recorded result differs'
lines=[]
for name,b in bodies.items():
    lines.append(name)
    lines.extend(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}' for i in decode(b,selected[name]))
for r in result['builds']:
    if r['repeat']: continue
    for name,x in r['functions'].items():
        lines.append(r['mode']+' '+name)
        lines.extend(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}' for i in decode(bytes.fromhex(x['hex'])))
assembly='\n'.join(line.rstrip() for line in lines)+'\n'
if '--write' in sys.argv: (P/'disassembly.tsv').write_text(assembly, encoding="utf-8")
else: assert (P/'disassembly.tsv').read_text(encoding="utf-8")==assembly
print('PASS: arithmetic boundary tests (3); target digest, four complete FDEs, four caller builds, six structural comparisons, repeated builds and seven control cases; holdout predicts no forced frame')
for r in result['builds'][::2]:
    print(r['mode'],{n:(x['length'],x['target_raw_equal']) for n,x in r['functions'].items()})
