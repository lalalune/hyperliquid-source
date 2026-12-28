#!/usr/bin/env python3
"""Static ELF reads and authored Rust tests only; writes exclusively under work/."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import capstone
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'work/worker36-native-preflight'
SOURCE = ROOT / 'src/node115-validator-unregister/native_preflight.rs'
PRIOR = HERE.parent / 'RE-010-node115-validator-unregister-source'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda data: hashlib.sha256(data).hexdigest()

def run(source, label, good):
    dst = OUT / label
    dst.mkdir(parents=True, exist_ok=True)
    (dst/'native_preflight.rs').write_text(source, encoding="utf-8")
    (dst/'checks.rs').write_bytes((HERE/'checks.rs').read_bytes())
    subprocess.run(['rustc','--edition=2021','--test','-Copt-level=3','-Ccodegen-units=2',
                    'checks.rs','-o','checks'], cwd=dst, check=True)
    result = subprocess.run([str(dst/'checks'),'--nocapture','--test-threads=1'], capture_output=True, text=True)
    (dst/'tests.log').write_text(result.stdout+result.stderr, encoding="utf-8")
    assert result.returncode == (0 if good else 101), result.stdout+result.stderr
    if not good: assert 'assertion' in result.stdout+result.stderr
    print(label, 'exit', result.returncode)
    if good: print(result.stdout, end='')
    return sha((dst/'checks').read_bytes())

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(data)==PIN
    support=HERE.parent/'RE-001-node115-registry-row-labels/verify.py'
    spec=importlib.util.spec_from_file_location('elf_support',support)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    image=module.Image(data)
    _, fdes=module.eh_frame_records(data,image.sections)
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    decoder.detail=True
    functions=[]; decoded={}
    for start,end in [(0x3c3d480,0x3c3f412),(0x4554cb0,0x4554e77),(0x4554e80,0x455504b)]:
        fde=[f for f in fdes if f['start']==start]
        assert len(fde)==1 and fde[0]['end']==end
        raw=image.get(start,end-start)
        rows=list(decoder.disasm(raw,start))
        assert sum(r.size for r in rows)==len(raw)
        decoded.update({i.address:i for i in rows})
        functions.append(dict(start=hex(start),end=hex(end),bytes=len(raw),sha256=sha(raw),
                              fde_offset=hex(fde[0]['offset']) if 'offset' in fde[0] else None))
    # Fresh full static replay supplies body/fact/call/import controls, reused by reference.
    verified=subprocess.check_output([sys.executable,'-B',str(PRIOR/'verify.py')],cwd=ROOT,text=True)
    (OUT/'prior-static.json').write_text(verified, encoding="utf-8")
    # Compact original observations. Decode boundaries come from complete FDEs.
    ranges=[(0x3c3d625,0x3c3d68a),(0x3c3d6a0,0x3c3d6e9),(0x3c3d6fa,0x3c3d71b),
            (0x3c3da7f,0x3c3db3b),(0x3c3db83,0x3c3dc0d),
            (0x3c3df02,0x3c3df1c),(0x4554e8b,0x4554eb6),
            (0x4554ed8,0x4554eeb),(0x4554f40,0x4554f74),(0x4555033,0x455503c)]
    original=[]
    for a,b in ranges:
        rows=[r for addr,r in decoded.items() if a<=addr<b]
        assert rows[0].address==a and rows[-1].address+rows[-1].size==b
        original.extend(f'{r.address:#x} {r.bytes.hex()} {r.mnemonic} {r.op_str}'.rstrip() for r in rows)
    (OUT/'original.txt').write_text('\n'.join(original)+'\n', encoding="utf-8")
    # Explicit xrefs into the complete compact helper FDEs.
    edges={0x3c3da8b:0x4554e80,0x3c3dbcb:0x4554cb0}
    for addr,target in edges.items():
        row=decoded[addr];assert row.mnemonic=='call' and row.operands[0].imm==target
    source=SOURCE.read_text(encoding="utf-8")
    first=run(source,'build-a',True);second=run(source,'build-b',True)
    assert first==second, 'two authored test builds differ'
    mutations=[('wrong-block-word','word(value, 0x20)?','word(value, 0x18)?'),
               ('wrong-related-key','value[0x3c..0x50]','value[0x38..0x4c]'),
               ('wrong-tree-value-stride','value: 88,','value: 80,'),
               ('wrong-tree-child','children: 0x2a0,','children: 0x2a8,'),
               ('renormalize-selected-head','let sum = raw_head.checked_add(index)','let sum = head.checked_add(index)'),
               ('skip-blocking-gate','if word(value, 0x20)? != 0','if word(value, 0x20)? == 0')]
    for label,old,new in mutations:
        assert old in source, old
        run(source.replace(old,new),label,False)
    inputs=[SOURCE,HERE/'checks.rs',HERE/'replay.py',PRIOR/'verify.py',PRIOR/'records.json',support,
            ROOT/'tools/elf_index.py',ROOT/'tools/fde_extents.py']
    result=dict(target_sha256=PIN,base='2d65fbbc2',
        tools=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
                   python=sys.version.split()[0],capstone=capstone.__version__),
        functions=functions,caller_edges={hex(k):hex(v) for k,v in edges.items()},
        input_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},
        test_binary_sha256=first,two_builds_equal=True,source_controls=[m[0] for m in mutations],
        comparison='safe snapshot implementation; no native ABI or byte identity claim; no masks',
        prior_static=json.loads(verified))
    (OUT/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print('PASS: full target authentication, selected FDEs/xrefs, prior static controls, new Rust checks and six rejected source mutations')
if __name__=='__main__': main()
