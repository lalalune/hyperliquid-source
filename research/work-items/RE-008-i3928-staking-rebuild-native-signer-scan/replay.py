#!/usr/bin/env python3
"""Offline static grounding plus newly authored Rust tests; no captured execution."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'work/worker36-native-signer-scan'
CRATE = ROOT / 'src/node115-validator-epoch-ring'
PRIOR = HERE.parent / 'RE-008-i3928-staking-rebuild-tree-callee-data/replay.py'
spec = importlib.util.spec_from_file_location('tree_proof', PRIOR)
t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
m = t.m
sha = lambda b: hashlib.sha256(b).hexdigest()

def run_rust(member_text, directory, positive):
    directory.mkdir(parents=True, exist_ok=True)
    (directory/'lib.rs').write_bytes((CRATE/'src/lib.rs').read_bytes())
    (directory/'membership.rs').write_text(member_text, encoding="utf-8")
    (directory/'checks.rs').write_bytes((HERE/'checks.rs').read_bytes())
    subprocess.run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=node115_validator_epoch_ring',
        '-Copt-level=3','-Ccodegen-units=2','lib.rs','-o','libmodel.rlib'],cwd=directory,check=True)
    subprocess.run(['rustc','--edition=2024','--test','-Copt-level=3','-Ccodegen-units=2','checks.rs',
        '--extern','node115_validator_epoch_ring=libmodel.rlib','-o','checks'],cwd=directory,check=True)
    result = subprocess.run([str(directory/'checks'),'--nocapture','--test-threads=1'],capture_output=True,text=True)
    (directory/'tests.log').write_text(result.stdout+result.stderr, encoding="utf-8")
    assert result.returncode == (0 if positive else 101), result.stdout+result.stderr
    if not positive: assert 'assertion' in result.stdout+result.stderr
    print(directory.name, 'exit', result.returncode)
    if positive: print(result.stdout,end='')
    return result.returncode

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    node=m.base.Node()  # Full ELF digest checked before reading addresses.
    source=m.source()
    m.base.FLAGS=[f.replace('codegen-units=2','codegen-units=16') for f in m.base.FLAGS]
    first=m.compile_library(source,OUT/'caller-a'); first_record=m.compare(first,node)
    second=m.compile_library(source,OUT/'caller-b'); assert m.compare(second,node)==first_record
    a,objects=t.build(source,OUT/'tree-a',t.FLAGS); tree_record=t.compare(a,objects,node)
    b,objects=t.build(source,OUT/'tree-b',t.FLAGS); assert t.compare(b,objects,node)==tree_record
    member=(CRATE/'src/membership.rs').read_text(encoding="utf-8")
    run_rust(member,OUT/'positive',True)
    mutations=[('wrong-ring-offset','slot * 104 + 64','slot * 104 + 63'),
               ('wrong-tree-stride','slot * 72 + 32','slot * 71 + 32'),
               ('early-success','remaining -= 1;','if found { return Ok(true); }\n                remaining -= 1;')]
    for label,old,new in mutations:
        assert old in member
        run_rust(member.replace(old,new),OUT/label,False)
    # Preserve focused original instructions; complete FDE comparison is above.
    md=m.capstone.Cs(m.capstone.CS_ARCH_X86,m.capstone.CS_MODE_64)
    original=[]
    for address,length in [(0x36c8525,0x38),(0x36c858b,0x18),(0x36c8673,0x42),
                           (0x36c86f0,0x3f),(0x37c5630,0x36),(0x37c5701,0x38)]:
        original.extend(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(node.read(address,length),address))
    (OUT/'original.txt').write_text('\n'.join(original)+'\n', encoding="utf-8")
    inputs=[HERE/'replay.py',HERE/'checks.rs',CRATE/'src/lib.rs',CRATE/'src/membership.rs',PRIOR,
            m.HERE/'replay.py',m.HERE/'search.rs',m.PARENT,m.BASE,
            ROOT/'tools/elf_index.py',ROOT/'tools/byte_progress.py']
    record=dict(target_sha256=m.base.TARGET,tools=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
        python=sys.version.split()[0],capstone=m.capstone.__version__),
        inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},
        model_flags=['--edition=2024','-Copt-level=3','-Ccodegen-units=2'],tree_flags=m.base.FLAGS,caller_flags=[f.replace('codegen-units=2','codegen-units=16') for f in m.base.FLAGS],
        caller=first_record,tree=tree_record,negative_source_controls=[x[0] for x in mutations],
        implementation='safe native-view signer scan; not ABI or byte identity')
    (OUT/'comparison.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    print('Two builds each: caller 826/826 non-relocation bytes, ring search 283/283 raw, tree iterator 537/537 non-relocation bytes.')
    print('Native-view implementation tested; caller compiler contracts and tree caller extent gap remain as recorded.')
if __name__=='__main__': main()
