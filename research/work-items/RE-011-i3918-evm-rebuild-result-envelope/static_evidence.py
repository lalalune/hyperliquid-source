#!/usr/bin/env python3
"""Digest-bound, bounded static CFG/call evidence; never executes the capture."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import evm_call_outcome_codec_115 as codec
import fde_extents

data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == codec.SHA115
image = codec.Image(data)
_, fdes, _ = fde_extents.fde_extents(data)
by_start = {r['start']: r for r in fdes}
start, end = 0x5af5570, 0x5af5af6
assert by_start[start]['end'] == end
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = list(md.disasm(image.read(start, end-start), start))
assert sum(i.size for i in ins) == end-start
bounds = {i.address for i in ins}
branches = []
for i in ins:
    if i.mnemonic.startswith('j') or i.mnemonic in ('call', 'ret'):
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            assert int(i.op_str, 16) in bounds
        branches.append({'va': hex(i.address), 'raw': i.bytes.hex(), 'instruction': i.mnemonic+' '+i.op_str})
table = 0x93d260
targets = [table + struct.unpack('<i', image.read(table + 4*k, 4))[0] for k in range(4)]
assert all(t in bounds for t in targets)
text = next(s for s in image.secs if s['name'] == '.text')
body = image.read(text['address'], text['size'])
starts = sorted(by_start)
xrefs = []
for opcode in (b'\xe8', b'\xe9'):
    p = -1
    while True:
        p = body.find(opcode, p+1)
        if p < 0 or p+5 > len(body): break
        site = text['address']+p
        if site+5+struct.unpack_from('<i',body,p+1)[0] != start: continue
        owner = by_start[starts[bisect.bisect_right(starts,site)-1]]
        assert site < owner['end']
        decoded = list(md.disasm(image.read(owner['start'],owner['end']-owner['start']),owner['start']))
        found = [i for i in decoded if i.address == site and i.mnemonic in ('call','jmp') and i.op_str == hex(start)]
        assert len(found) == 1
        xrefs.append({'site':hex(site),'owner_start':hex(owner['start']),'owner_end':hex(owner['end']),'raw':found[0].bytes.hex()})
print(json.dumps({'target_sha256':codec.SHA115,'capstone':capstone.__version__,'coordinates':'ELF virtual addresses','body_sha256':hashlib.sha256(image.read(start,end-start)).hexdigest(),'decoded_instructions':len(ins),'jump_table':hex(table),'jump_table_raw':image.read(table,16).hex(),'arms':[hex(t) for t in targets],'control_flow':branches,'direct_xrefs':xrefs,'limitations':'Inbound scan only checks E8/E9 direct rel32 edges and validates each against its containing FDE decode; indirect callers and complete caller semantics remain open.'},indent=2, sort_keys=True))
