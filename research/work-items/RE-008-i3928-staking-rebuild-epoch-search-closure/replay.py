#!/usr/bin/env python3
"""Static ELF comparisons and independent Rust tests; never executes the target."""
import argparse
import importlib.util
import json
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-008-node115-staking-identity-batch-1/verify.py'
spec = importlib.util.spec_from_file_location('staking_batch1', BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
PARENT = ROOT / 'research/work-items/RE-008-node115-staking-identity-batch-3/probe.rs'
PARENT_SHA = '80c6ea41b5c52b266a91e7dc1bf75d0298f4e8ee890d15e16606b324fef905fa'
sha = lambda b: hashlib.sha256(b).hexdigest()

def source():
    data = PARENT.read_bytes()
    assert sha(data) == PARENT_SHA, 'prior independent source changed'
    text = data.decode()
    a = text.index('/// Contract for 0x4551810:')
    b = text.index('\nimpl<K: Ord, V>', a)
    return text[:a] + (HERE/'search.rs').read_text(encoding="utf-8") + text[b:]

def compile_library(text, folder):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'probe.rs').write_text(text, encoding="utf-8")
    subprocess.run(['rustc', *base.FLAGS, 'probe.rs', '-o', 'libp.rlib'],cwd=folder,check=True)
    objects = [base.Object(m) for m in base.members((folder/'libp.rlib').read_bytes())]
    found={}
    for obj in objects:
        for name,kind,*_ in obj.symbols:
            if kind == 2:
                found[name] = obj.function(name)
    return found

def find(found, fragment):
    hits=[(name,data) for name,data in found.items() if fragment in name]
    assert len(hits)==1,(fragment,[n for n,_ in hits])
    return hits[0]

def compare(found,node):
    helper, (code,relocs)=find(found,'binary_search_by17')
    parent, (caller,calls)=find(found,'is_active_validator')
    target=node.read(0x4551810,283)
    original=node.read(0x36c8430,838)
    assert node.fdes({0x4551810,0x36c8430})=={0x4551810:283,0x36c8430:838}
    assert len(code)==283 and code==target and not relocs, 'complete raw search body'
    assert len(caller)==838
    plan=[(190,helper,0x4551810),(580,'tree_step',0x37c5530),(679,'drop_error',0x36dae30)]
    assert len(calls)==3
    masked=set()
    edges=[]
    for (offset,kind,addend,symbol),(want,fragment,dest) in zip(calls,plan):
        assert (offset,kind,addend)==(want,4,-4) and fragment in symbol
        assert original[offset-1]==0xe8 and caller[offset-1]==0xe8
        actual=0x36c8430+offset+4+struct.unpack_from('<i',original,offset)[0]
        assert actual==dest
        masked.update(range(offset,offset+4))
        built=found[symbol][0]
        extent=node.fdes({dest})[dest]
        edges.append(dict(offset=offset,kind=kind,addend=addend,symbol=symbol,target=hex(dest),
                          compiled_extent=len(built),target_fde_extent=extent,
                          compiled_sha256=sha(built),raw_equal=(len(built)==extent and built==node.read(dest,extent)),
                          status='closed raw body, call-free' if dest==0x4551810 else 'unclosed; no placement credit'))
    assert all(caller[i]==original[i] for i in range(838) if i not in masked)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    instructions=list(md.disasm(target,0x4551810))
    assert sum(i.size for i in instructions)==283
    starts={i.address for i in instructions}
    branches=[]
    for i in instructions:
        assert i.mnemonic != 'call' and 'rip' not in i.op_str
        if i.mnemonic.startswith('j'):
            dest=int(i.op_str,16); assert dest in starts
            branches.append([hex(i.address),hex(dest)])
    # Controls bypass whole-image authentication and alter comparison inputs.
    killed=0
    for i in range(len(code)):
        changed=bytearray(code);changed[i]^=1
        assert changed!=target
        killed+=1
    for offset,_,_,_ in calls:
        changed=bytearray(original);changed[offset]^=1
        actual=0x36c8430+offset+4+struct.unpack_from('<i',changed,offset)[0]
        assert actual!=next(p[2] for p in plan if p[0]==offset)
    return dict(target_sha256=base.TARGET,
                parent=dict(start='0x36c8430',end='0x36c8776',compiled_sha256=sha(caller),target_sha256=sha(original),
                    compiled_hex=caller.hex(),raw_equal_bytes=sum(a==b for a,b in zip(caller,original)),
                    bytes=838,nonrelocation_equal_bytes=826,relocation_bytes=12,edges=edges),
                search=dict(start='0x4551810',end='0x455192b',compiled_sha256=sha(code),compiled_hex=code.hex(),
                    bytes=283,raw_equal_bytes=283,relocations=[],instructions=len(instructions),branches=branches),
                controls=dict(search_byte_changes_rejected=killed,redirected_calls_rejected=3))

def run_tests(text, folder, expected):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'probe.rs').write_text(text+'\n'+(HERE/'checks.rs').read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(['rustc','--edition=2024','--test','-Copt-level=3','probe.rs','-o','checks'],cwd=folder,check=True)
    result=subprocess.run([str(folder/'checks'),'--nocapture'],capture_output=True,text=True)
    (folder/'tests.log').write_text(result.stdout+result.stderr, encoding="utf-8")
    assert (result.returncode==0)==expected,result.stdout+result.stderr
    print(('positive' if expected else 'negative')+' Rust checks:', result.returncode)
    if expected:
        print(result.stdout,end='')
    else:
        assert result.returncode == 101 and 'assertion' in result.stdout + result.stderr
        for line in (result.stdout + result.stderr).splitlines():
            if any(word in line for word in ['assertion', 'left:', 'right:']): print(line)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',required=True);args=parser.parse_args()
    out=(ROOT/args.out).resolve();assert out.is_relative_to(ROOT/'work')
    out.mkdir(parents=True,exist_ok=True)
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    assert version.startswith('rustc 1.95.0 '),version
    node=base.Node(); text=source()
    first=compile_library(text,out/'first');second=compile_library(text,out/'second')
    record=compare(first,node);assert record==compare(second,node)
    record['tools']={'rustc':version,'capstone':capstone.__version__,'python':sys.version.split()[0]}
    record['flags']=base.FLAGS
    record['source_sha256']=sha(text.encode())
    record['input_files']={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [PARENT,BASE,HERE/'search.rs',HERE/'checks.rs',ROOT/'tools/elf_index.py',ROOT/'tools/byte_progress.py']}
    run_tests(text,out/'tests',True)
    run_tests(PARENT.read_text(encoding="utf-8"),out/'old-placeholder',False)
    mutant=text.replace('rows.binary_search_by(|(candidate, _)| candidate.cmp(key))',
       'rows.iter().position(|(candidate, _)| candidate == key).ok_or_else(|| rows.iter().take_while(|(candidate, _)| candidate < key).count())')
    assert mutant!=text
    run_tests(mutant,out/'first-equal-mutant',False)
    record['controls']['old_placeholder_tests']='rejected'
    record['controls']['first_equal_mutant_tests']='rejected'
    (out/'comparison.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    print('two builds agree; search 283/283 raw; caller 826/826 outside 12 relocation bytes')
    print('remaining callees:',[(e['symbol'],e['compiled_extent'],e['target_fde_extent']) for e in record['parent']['edges'][1:]])
if __name__=='__main__': main()
