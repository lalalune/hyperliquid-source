#!/usr/bin/env python3
"""Authenticate #115 and replay bounded static FDE/CFG/relocation observations."""
import hashlib, importlib.util, json, sys
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]
spec=importlib.util.spec_from_file_location('image115',ROOT/'research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
im=m.Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
functions={};lines=[];branches=[];controls=[]
for start in [0x4546140,0x4572f70]:
    f=im.by_start[start];raw=im.read(start,f['end']-start)
    decoded=list(im.md.disasm(raw,start));assert sum(i.size for i in decoded)==len(raw)
    functions[hex(start)]={'end':hex(f['end']),'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'file_offset':hex(im.off(start))}
    starts={i.address for i in decoded}
    for i in decoded:
        lines.append(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
            assert i.operands[0].imm in starts
            branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
            changed=bytearray(i.bytes);changed[-1]^=1
            changed=list(im.md.disasm(bytes(changed),i.address))
            assert [(x.mnemonic,x.op_str,x.size) for x in changed]!=[(i.mnemonic,i.op_str,i.size)]
            controls.append(hex(i.address))
# The selected writer xref and ABI argument preparation; bounded, not all callers.
raw=im.read(0x3ce12cf,0x3ce1320-0x3ce12cf)
xref=[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in im.md.disasm(raw,0x3ce12cf)]
assert any('call 0x4546140' in line for line in xref)
record={'target_sha256':m.PIN,'functions':functions,'branches':branches,
        'relocations':{hex(a):list(im.relocs()[a]) for a in [0x64df568,0x64eabb0,0x64df6b8]},
        'writer_xref':xref,'branch_corruptions_distinguished':controls}
assert record['relocations']['0x64df568']==['GLOB_DAT','memmove']
render='\n'.join(lines+xref)+'\n'
if '--write' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    (HERE/'disassembly.txt').write_text(render, encoding="utf-8")
else:
    assert record==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    assert render==(HERE/'disassembly.txt').read_text(encoding="utf-8")
print(json.dumps({'fdes':functions,'cfg_edges':len(branches),'branch_controls':len(controls),'capstone':capstone.__version__,'relocations':record['relocations']},sort_keys=True))
