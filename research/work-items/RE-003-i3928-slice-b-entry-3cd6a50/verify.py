#!/usr/bin/env python3
"""Rebuild a rejected clean-room entry candidate; never place bytes or register credit."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-008-node115-l1map-entry-layouts'
spec = importlib.util.spec_from_file_location('entry_tools', BASE / 'verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
START, END = 0x3cd6a50, 0x3cd6e0f
VARIANTS = {'nested': 'Vec<(String, String)>', 'plain': 'Vec<u8>',
            'large': 'Vec<(String, [u64; 78])>'}


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kwargs).stdout


def compare(code, body, rels):
    mask = {i for r in rels for i in range(r['offset'], r['offset'] + r['width'])}
    return [i for i in range(min(len(code), len(body))) if i not in mask and code[i] != body[i]]


def rebuild(name, ty, body, data):
    with tempfile.TemporaryDirectory(prefix='entry-', dir=ROOT / 'work') as tmp:
        tmp = Path(tmp)
        (tmp / 'l1map.rs').write_text(V.FOUNDATION.read_text() + '\n' +
            f'type Value = {ty};\n' + (HERE / 'users.rs').read_text())
        (tmp / 'candidate.rs').write_text((BASE / 'candidate.rs').read_text())
        run(['rustc', '+1.95.0', *V.BRIDGE, str(BASE / 'bridge.rs'), '-o', 'libbridge.rlib'], cwd=tmp)
        run(['rustc', '+1.95.0', *V.FLAGS, '--crate-name=down', '-L', '.', '--extern',
             'bridge=libbridge.rlib', 'candidate.rs', '-o', 'down.so', *V.LINK], cwd=tmp)
        secs = V.sections(tmp)
        obj, = secs['.text.probe_a']
        entries = {r['symbol'] for r in V.relocs(obj, '.text.probe_a') if re.search(r'L1Map.*5entry', r['symbol'])}
        sym, = entries
        _, code, rels, lsda, binding = V.extract(tmp, secs, sym)
        diffs = compare(code, body, rels)
        row = dict(value_type=ty, source_symbol=sym, binding=binding, bytes=len(code),
                   source_sha256=hashlib.sha256(code).hexdigest(),
                   nonrelocation_diff_offsets=diffs, equal_length=len(code) == len(body))
        if name != 'plain':
            assert len(code) == len(body) and not diffs
            assert binding == ['T']
            fde = next(f for f in V.fde_extents(data)[1] if f['start'] == START)
            assert lsda == data[V.va_off(data, fde['lsda']):V.va_off(data, fde['lsda']) + len(lsda)]
            row['lsda_equal_bytes'] = len(lsda)
            forward, reverse, mappings = {}, {}, []
            for r in rels:
                dest = START + r['offset'] + struct.unpack_from('<i', body, r['offset'])[0] - r['addend']
                assert forward.setdefault(r['symbol'], dest) == dest
                assert reverse.setdefault(dest, r['symbol']) == r['symbol']
                mappings.append({**r, 'target_destination': hex(dest)})
            row['relocations'] = mappings
            # No literal or jump-table relocations: each is a direct call or a GOT call.
            assert all(body[r['offset']-1] == 0xe8 if r['kind'] == 4 else
                       r['kind'] == 9 and body[r['offset']-2:r['offset']] == b'\xff\x15' for r in rels)
            drop = next(r['symbol'] for r in mappings if r['target_destination'] == '0x458f660')
            _, dropcode, _, _, _ = V.extract(tmp, secs, drop)
            dropobj, = secs['.text.' + drop]
            dropasm = run(['objdump', '-d', '-j', '.text.' + drop, str(dropobj)])
            # Target element stride 0x288 versus candidate's two Strings (48 bytes).
            stride = 48 if name == 'nested' else 648
            assert re.search(r'add\s+\$0x' + format(stride, 'x') + ',', dropasm)
            target_drop = next(f for f in V.fde_extents(data)[1] if f['start'] == 0x458f660)
            assert len(dropcode) != target_drop['end'] - target_drop['start']
            row['cleanup_candidate'] = {'symbol': drop, 'bytes': len(dropcode),
                'sha256': hashlib.sha256(dropcode).hexdigest(), 'element_stride': stride, 'target_bytes': target_drop['end'] - target_drop['start'],
                'target_element_stride': 648, 'equivalent': False}
            mutated = bytearray(code); mutated[0] ^= 1
            assert compare(mutated, body, rels) == [0]
            row['unmasked_corruption_rejected'] = True
        else:
            assert len(code) != len(body) or diffs
        return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', help='required: compile all three variants')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.rebuild, 'Use --rebuild; cached bytes are not evidence'
    data = V.load()
    fdes = V.fde_extents(data)[1]
    fde = next(f for f in fdes if f['start'] == START)
    assert fde['end'] == END
    body = data[V.va_off(data, START):V.va_off(data, END)]
    # Instruction-level constraints from the actual entry body.
    anchors = {0x3cd6a8c:'4883f820', 0x3cd6bc0:'49837f183f',
               0x3cd6c86:'48c1e003488d3480', 0x3cd6cf2:'0fb7b9c2010000',
               0x3cd6d10:'4189ea452a5108', 0x3cd6d2d:'4d3b31',
               0x3cd6d90:'40886b28'}
    for va, hexbytes in anchors.items():
        want = bytes.fromhex(hexbytes)
        assert data[V.va_off(data,va):V.va_off(data,va)+len(want)] == want
    # Read-only callee evidence; the owned reconstruction target remains inside Slice B.
    stride = bytes.fromhex('4881c588020000')
    assert data[V.va_off(data,0x458f740):V.va_off(data,0x458f740)+len(stride)] == stride
    result = {'target_sha256': V.SHA, 'start': hex(START), 'end': hex(END),
        'target_body_sha256': hashlib.sha256(body).hexdigest(), 'fde_bytes': len(body),
        'status': 'rejected: matching entry body has unequal cleanup referent',
        'credited_fdes': 0, 'credited_bytes': 0, 'identity_gate_requested': False,
        'instruction_anchors': {hex(k):v for k,v in anchors.items()},
        'variants': {name: rebuild(name, ty, body, data) for name, ty in VARIANTS.items()}}
    out = json.dumps(result, indent=2) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(out)
    else:
        assert json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004) == result, 'records drift'
    print(out)

if __name__ == '__main__':
    main()
