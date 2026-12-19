#!/usr/bin/env python3
"""Offline check of the OrderBuilderInfo / SubBuilder vtable sub-packet (issue 3913). Reads node #115 and results.json."""
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fees_data_objects_check', HERE.parent / 'check.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

VTABLES = {a: base.VTABLES[a] for a in ('0x64503a0', '0x64526c0', '0x6452ba8', '0x6452bc8')}
EXPECT = {'split': {'equal': ['0x64503a0', '0x64526c0', '0x6452ba8'], 'callee': ['0x6452bc8']},
          'single': {'equal': ['0x64526c0', '0x6452ba8'], 'callee': ['0x64503a0', '0x6452bc8']}}
EXPECT_FN = {'split': {'0x2d48450': 'callee', '0x2d48b00': 'equal', '0x4301aa0': 'equal', '0x2e21fb0': 'equal',
                       '0x2c7c7e0': 'equal', '0x22f4a30': 'not paired'},
             'single': {'0x2d48450': 'callee', '0x2d48b00': 'callee', '0x4301aa0': 'not paired',
                        '0x2e21fb0': 'equal', '0x2c7c7e0': 'equal', '0x22f4a30': 'not paired'}}
# (va, string) pairs the two Debug bodies pass: struct name, then field names in call order.
NAMES = {0x454e40: b'OrderBuilderInfo', 0x616851: b'builder', 0x4599b8: b'fee_rate', 0x617d3b: b'sub_builders',
         0x616d67: b'SubBuilder', 0x6175d4: b'share'}
TEMPLATE = (0x438f6b, bytes.fromhex('05') + b'User(')  # format template of 0x4301aa0


def validate(results, node, windows):
    for a, (size, align, method) in VTABLES.items():
        va = int(a, 16)
        assert [node.word(va + 8 * i) for i in range(4)] == [0, size, align, int(method, 16)], a
        assert int(method, 16) in windows, ('method has no window', a, method)
    for va, s in NAMES.items():
        assert node.read(va, len(s)) == s, hex(va)
    assert node.read(TEMPLATE[0], len(TEMPLATE[1])) == TEMPLATE[1]
    # 0x22f4a30 keeps DebugList::entry out of line: it loads GOT slot 0x64dfa40 (mov rbp,[rip+d]) at 0x22f4a8e.
    body = node.read(0x22f4a8e, 7)
    assert body[:3] == bytes.fromhex('488b2d') and 0x22f4a95 + struct.unpack('<i', body[3:])[0] == 0x64dfa40
    for tag, want in EXPECT.items():
        objs = results[tag]['objects']
        for verdict, addrs in want.items():
            got = sorted(a for a, r in objs.items() if r['verdict'] == verdict)
            assert got == sorted(addrs), (tag, verdict, got)
        fns = {a: r['verdict'] for a, r in results[tag]['functions'].items()}
        assert fns == EXPECT_FN[tag], (tag, fns)
    return len(VTABLES)


def main():
    assert hashlib.sha256(base.NODE.read_bytes()).hexdigest() == base.SHA
    results = json.loads((HERE / 'results.json').read_text())
    n = validate(results, base.Node(base.NODE), base.registered())
    print(f'decoded vtables: {n}; equal with Addr in its own crate: 3 (0x64503a0 0x64526c0 0x6452ba8); '
          'one-crate control: 2; still callee-differs: 0x6452bc8 (0x22f4a30 <&Vec<SubBuilder> as Debug>::fmt)')
    print('OK')


if __name__ == '__main__':
    main()
