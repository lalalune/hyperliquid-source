#!/usr/bin/env python3
"""Static #115 ownership evidence; no reconstructed-byte or completion claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
V = runpy.run_path(str(ROOT / 'research/work-items/RE-001-i3925-vaults-owner-ledger/verify.py'))
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True
PARENT = 0x4d8ead0
# Exact label-write instructions followed by a direct call, all inside one FDE.
CASES = [
    dict(start=0x4e0c590, end=0x4e0c7be, label='delayed', block=0x4d8f3b2,
         call=0x4d8f3d4, payload=0x4e0f640),
    dict(start=0x4e0e2d0, end=0x4e0e38e, label='setGlobal', block=0x4d8ee77,
         call=0x4d8ee9d, payload=0x527ab30),
    dict(start=0x4e0eeb0, end=0x4e0ef6e, label='liquidation', block=0x4d8f09f,
         call=0x4d8f0c8, payload=0x52abd30),
]

def check(row, read=V['read']):
    if V['extents'].get(row['start']) != row['end']:
        return False
    if not PARENT <= row['block'] < row['call'] < V['extents'][PARENT]:
        return False
    regs, output = {}, {}
    insns = list(CS.disasm(read(row['block'], row['call'] + 5 - row['block']), row['block']))
    for i in insns[:-1]:
        if i.mnemonic not in ('mov', 'movabs') or len(i.operands) != 2:
            continue
        dst, src = i.operands
        value = src.imm if src.type == X86_OP_IMM else regs.get(src.reg) if src.type == X86_OP_REG else None
        if dst.type == X86_OP_REG:
            regs[dst.reg] = value
        elif dst.type == X86_OP_MEM and value is not None:
            m = dst.mem
            if i.reg_name(m.base) != 'rcx' or i.reg_name(m.index) != 'rsi' or m.scale != 1:
                continue
            for n in range(dst.size):
                output[m.disp + n] = (value >> (8 * n)) & 255
    last = insns[-1]
    return (last.address == row['call'] and last.mnemonic == 'call'
            and last.operands[0].type == X86_OP_IMM and last.operands[0].imm == row['start']
            and bytes(output.get(n, 0) for n in range(len(row['label']))) == row['label'].encode()
            and row['payload'] in V['facts'](row['start'])[0]
            and row['payload'] in V['extents'])

def overlaps():
    result = []
    for p in [ROOT / 'research/byte-windows.json', *sorted((ROOT / 'research/byte-windows').glob('*.json'))]:
        for w in json.loads(p.read_text()).get('windows', []):
            if w.get('target') != 'node115':
                continue
            for r in CASES:
                if w['start'] < r['end'] and r['start'] < w['end']:
                    result.append(dict(start=hex(r['start']), id=w['id']))
    return result

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--builds', action='store_true')
    args = ap.parse_args()
    print('Node #115', V['SHA'], 'capstone', capstone.__version__)
    before = overlaps()
    records, controls = [], 0
    for r in CASES:
        assert check(r), r
        for key, value in [('start', r['start'] + 1), ('end', r['end'] + 1),
                           ('label', r['label'] + '!'), ('payload', r['payload'] + 1)]:
            bad = dict(r, **{key: value})
            assert not check(bad), bad
            controls += 1
        # Alter the actual call displacement, preserving the opcode and all label bytes.
        def corrupt(va, size):
            b = bytearray(V['read'](va, size))
            at = r['call'] + 1 - va
            if 0 <= at < size:
                b[at] ^= 1
            return bytes(b)
        assert not check(r, corrupt)
        controls += 1
        body = V['read'](r['start'], r['end'] - r['start'])
        records.append(dict(r, body_sha256=hashlib.sha256(body).hexdigest(),
                            status='action payload field; module owner inferred, no byte credit'))
        print(hex(r['start']), len(body), 'B:', r['label'], 'call', hex(r['call']), 'payload', hex(r['payload']))
    doc = dict(target_sha256=V['SHA'], parent_start=PARENT, parent_end=V['extents'][PARENT],
               parent_sha256=hashlib.sha256(V['read'](PARENT, V['extents'][PARENT]-PARENT)).hexdigest(),
               records=records, negative_controls=controls, reconstructed_windows=0)
    if args.write:
        (HERE / 'records.json').write_text(json.dumps(doc, indent=2) + '\n')
    assert json.loads((HERE / 'records.json').read_text()) == doc
    print('Negative controls rejected:', controls)
    print('Registry overlap inspection:', before)
    if args.builds:
        for n in range(2):
            with tempfile.TemporaryDirectory(prefix='vaults-upper-check-') as tmp:
                print('Independent clean Rust test build', n + 1, flush=True)
                subprocess.run(['cargo', '+1.95.0', 'test', '--offline', '--locked',
                                '--manifest-path', str(ROOT / 'src/vaults/Cargo.toml')],
                               env=dict(os.environ, CARGO_TARGET_DIR=tmp), check=True)
        print('Two clean vaults test builds passed; these do not establish serializer equivalence.')
    assert overlaps() == before
    print('PASS: three bounded action-field identifications; 938 B; zero byte credit; no gate change')

if __name__ == '__main__':
    main()
