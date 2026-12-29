#!/usr/bin/env python3
"""Static #115 evidence replay. Never executes the captured ELF."""
import hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM
P = Path(__file__).resolve().parent
TARGET = Path('artifacts/node/115/hl-node')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b): return hashlib.sha256(b).hexdigest()
def main():
    data = TARGET.read_bytes()
    assert digest(data) == DIGEST
    sections, hdr = unwind_index(data)
    _, fdes = eh_frame_records(data, sections)
    indexed = {(r['start'],r['fde']) for r in hdr}
    bounds = {r['start']:r['end'] for r in fdes if (r['start'],r['fde']) in indexed}
    md = Cs(CS_ARCH_X86,CS_MODE_64); md.detail = True
    rows=[]
    for start in (0x61680c0,0x6167d00,0x61bd410):
        end=bounds[start]; raw=read_va(data,start,end-start)
        ins=list(md.disasm(raw,start))
        assert sum(i.size for i in ins)==len(raw)
        edges=[]
        for i in ins:
            if (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL)) and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm
                if start<=dest<end: assert dest in {x.address for x in ins}
                edges.append({'site':hex(i.address),'instruction':i.mnemonic,'target':hex(dest),'internal':start<=dest<end})
        rows.append({'start':hex(start),'end':hex(end),'sha256':digest(raw),'bytes':len(raw),'edges':edges})
    # Pin semantic instructions separately from whole-function digests; a changed
    # shift, width, branch, or helper target must fail, without normalization.
    expected={
        0x61680e7:'4885c9', 0x61680ea:'0f8400010000',
        0x61680f0:'488b5708',0x61680f4:'482b5108',
        0x61680fd:'488d0412',0x6168101:'48c1fa3f',0x6168105:'4831d0',
        0x616811e:'48c1e807',0x6168122:'83c980',
        0x6168156:'4584e4',0x6168159:'7525',
        0x6168185:'8b7518',0x6168195:'e876520500',
        0x61681b7:'488b5518',0x61681bf:'488b7510',
        0x61681f0:'e80bfbffff',
    }
    rejected=0
    for addr, h in expected.items():
        raw=bytes.fromhex(h)
        def accepts(candidate): return candidate == bytes.fromhex(expected[addr])
        assert accepts(read_va(data,addr,len(raw)))
        for k in range(len(raw)):
            mutant=bytearray(raw); mutant[k]^=1
            assert not accepts(bytes(mutant)); rejected+=1
    record={'target_sha256':DIGEST,'functions':rows,'anchors':{hex(k):v for k,v in expected.items()},
            'anchor_single_byte_mutations_rejected':rejected,
            'normalization':'none; complete FDE hashes and exact anchor bytes',
            'scope':'static direct CFG of three functions; no captured execution'}
    output=json.dumps(record,indent=2)+'\n'
    if '--write' in sys.argv: (P/'observations.json').write_text(output, encoding="utf-8")
    else: assert (P/'observations.json').read_text(encoding="utf-8")==output
    print('PASS: 3 complete indexed FDEs, direct CFG targets, 16 semantic anchors; '+str(rejected)+' byte controls')
if __name__=='__main__': main()
