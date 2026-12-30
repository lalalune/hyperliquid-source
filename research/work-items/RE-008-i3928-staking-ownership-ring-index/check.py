#!/usr/bin/env python3
"""Static proof anchors for the #115 split-ring search and its ownership consumer."""
import hashlib, importlib.util, json, sys
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
spec=importlib.util.spec_from_file_location('image115',ROOT/'research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
im=m.Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
addresses=[0x455913b,0x4559145,0x4559147,0x455914a,0x4559150,0x4559153,0x4559157,0x455915a,0x4559160,0x4559163,0x4559165,0x4559169,0x4559172,0x455918a,0x4559190,0x4559195,0x45591b4,0x45591b7,0x45591bc,0x45591bf,0x45591dc,0x45591df,0x45591e7,0x4559206,0x4559209,0x4559225,0x455922d,0x4559238,0x455923c,0x4559243,0x4559266,0x455926e,0x4559270,0x4559273,0x4559279,0x4559283,0x45592aa,0x45592b5,0x45592d6,0x45592d9,0x45592fd,0x455930c,0x4559310,0x4559317,0x455933a,0x4559342,0x4559346,0x4559349,0x4559353,0x4559356,0x4559359,0x3ce1208,0x3ce1218,0x3ce121c,0x3ce1223,0x3ce12cf,0x3ce12d1,0x3ce130e,0x3ce1317,0x3ce1344,0x3ce1347,0x3ce134d,0x3ce1352,0x3ce1357,0x3ce135a,0x3ce135e,0x3ce1361,0x3ce1366,0x3ce136a,0x3ce1372,0x3ce14aa,0x3ce14ae,0x3ce14b2,0x3ce14b7,0x3ce14ba,0x3ce14be,0x3ce14c2,0x3ce14c5,0x3ce14ca,0x3ce153d]
addresses += [0x45591c2,0x45591ca,0x45591cd,0x45591d5,0x45591d8,0x455920c,0x4559214,0x4559217,0x455921f,0x4559222,0x45592dc,0x45592e4,0x45592e7,0x45592ef,0x45592f2]
functions={}
ins={}
for start in [0x4559130,0x3ce1080]:
    f=im.by_start[start]; raw=im.read(start,f['end']-start)
    decoded=list(im.md.disasm(raw,start)); assert sum(i.size for i in decoded)==len(raw)
    ins.update({i.address:i for i in decoded})
    functions[hex(start)]={'end':hex(f['end']),'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
anchors={hex(a):{'bytes':ins[a].bytes.hex(),'instruction':ins[a].mnemonic+' '+ins[a].op_str} for a in addresses}
branches=[]
for a,i in ins.items():
    if 0x4559130<=a<0x455936b and i.mnemonic.startswith('j'):
        dest=i.operands[0].imm; assert dest in ins and 0x4559130<=dest<0x455936b
        branches.append([hex(a),i.mnemonic,hex(dest)])
record={'target_sha256':m.PIN,'functions':functions,'anchors':anchors,'lookup_cfg_branches':branches,'memcmp_relocation':list(im.relocs()[0x64dfb50])}
if '--write' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    with (HERE/'selected-disassembly.txt').open('w') as out:
        for a in addresses: out.write(f'{a:#x}: {anchors[hex(a)]["bytes"]} {anchors[hex(a)]["instruction"]}\n')
else:
    assert record==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
# Corrupt each instruction independently; decode and compare semantic operands.
# Whole-image/body hashes deliberately do not participate in these controls.
rejected=0
for a in addresses:
    original=ins[a]; raw=bytearray(original.bytes); raw[-1]^=1
    altered=list(im.md.disasm(bytes(raw),a))
    semantic=[(i.mnemonic,i.op_str,i.size) for i in altered]
    assert semantic != [(original.mnemonic,original.op_str,original.size)], hex(a)
    rejected+=1
print(f'PASS: {len(functions)} FDEs, {len(addresses)} instruction anchors, {len(branches)} lookup CFG branches; {rejected} operand corruptions distinguished')
print('memcmp relocation:',im.relocs()[0x64dfb50])
print('Capstone',capstone.__version__)
