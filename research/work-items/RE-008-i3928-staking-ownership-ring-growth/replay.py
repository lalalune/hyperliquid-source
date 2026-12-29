#!/usr/bin/env python3
"""Static target proof and authored Rust only; default never writes tracked files."""
import hashlib, importlib.util, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
PARSER=ROOT/'research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py'
spec=importlib.util.spec_from_file_location('image115',PARSER);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
im=m.Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
records={};raw=[];edges=[];controls=[];slots={}
for a in [0x455f010,0x43bc7c0]:
    f=im.by_start[a];body=im.read(a,f['end']-a);ins=list(im.md.disasm(body,a));starts={i.address for i in ins}
    assert sum(i.size for i in ins)==len(body)
    records[hex(a)]={'end':hex(f['end']),'size':len(body),'file_offset':hex(im.off(a)),'sha256':hashlib.sha256(body).hexdigest()}
    for i in ins:
        raw.append(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
            assert i.operands[0].imm in starts;edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic in ('call','jmp') and i.operands[0].type==capstone.x86.X86_OP_MEM:
            op=i.operands[0];assert op.mem.base==capstone.x86.X86_REG_RIP
            slot=i.address+i.size+op.mem.disp;slots[hex(slot)]=list(im.relocs()[slot])
        if i.mnemonic not in ('push','pop','ret'):
            b=bytearray(i.bytes);b[-1]^=1
            changed=[(x.mnemonic,x.op_str,x.size) for x in im.md.disasm(bytes(b),i.address)]
            assert changed!=[(i.mnemonic,i.op_str,i.size)]
            controls.append(hex(i.address))
# Selected incoming xref and allocator arithmetic dependency (not whole adapter).
for a,end in [(0x454615b,0x4546176),(0x43bd558,0x43bd597),(0x43bd607,0x43bd639)]:
    raw.extend(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in im.md.disasm(im.read(a,end-a),a))
assert slots['0x64e64e8']==['RELATIVE',0x43bc7c0]
assert slots['0x64df568']==['GLOB_DAT','memmove']
assert im.relocs()[0x64eabb0]==('RELATIVE',0x455f010)
bad=bytearray(im.data);bad[im.off(0x455f032)]^=1
try:
    m.Image(bad)
except ValueError as e:
    assert 'SHA-256 mismatch' in str(e)
else:
    raise AssertionError('corrupt image accepted')
record={'target':m.PIN,'functions':records,'dependency_fde':{k:hex(im.by_start[0x43bd550][k]) for k in ('start','end')},'cfg':edges,'slots':slots,'instruction_controls':controls,'parser_sha256':hashlib.sha256(PARSER.read_bytes()).hexdigest()}
render='\n'.join(raw)+'\n'
if '--record' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(HERE/'disassembly.txt').write_text(render, encoding="utf-8")
else:
    assert record==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    assert render==(HERE/'disassembly.txt').read_text(encoding="utf-8")
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 '),version
out=ROOT/'work/worker35';out.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(prefix='growth-',dir=out) as temp:
    bins=[Path(temp)/x for x in ('one','two')]
    for binary in bins:subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'probe.rs'),'-o',str(binary)],check=True)
    assert bins[0].read_bytes()==bins[1].read_bytes()
    positive=subprocess.check_output([str(bins[0])],text=True).strip()
    negative={}
    for mutation in ['minimum','wrap','tie','stride','head','truncate','destination']:
        r=subprocess.run([str(bins[0]),mutation],capture_output=True,text=True)
        assert r.returncode!=0,mutation
        assert 'panicked at' in r.stderr,mutation
        negative[mutation]={'exit':r.returncode,'diagnostic':next(x for x in r.stderr.splitlines() if 'failed' in x or 'assertion' in x)}
    result={'rustc':version,'capstone':capstone.__version__,'static_functions':len(records),'cfg_edges':len(edges),'instruction_controls':len(controls),'model':positive,'negative_controls':negative,'model_two_build_sha256':hashlib.sha256(bins[0].read_bytes()).hexdigest()}
print(json.dumps(result,indent=2))
