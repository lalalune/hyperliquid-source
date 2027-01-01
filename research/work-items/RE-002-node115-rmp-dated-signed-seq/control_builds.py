#!/usr/bin/env python3
"""The compared function under builds of its harness that change one property each. Static; nothing is run.

control_builds.py     build the variants below (work/hlm-target unless HLM_TARGET is set); each must fail the comparison
"""
import copy, importlib.util, re, sys

sys.dont_write_bytecode = True
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('packet_verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(spec)
sys.modules['packet_verify'] = v
spec.loader.exec_module(v)

VARIANTS = (
    ('noholder', dict(cargo=['--bin', 'dated', '--features', 'noholder'])),   # the wire record's writer has one user
    ('notuple', dict(cargo=['--bin', 'dated', '--features', 'notuple'])),     # no other pair that starts with the time
    ('units8', dict(units=8)),                                                # same source, 8 units
    ('units1', dict(units=1)),                                                # same source, 1 unit
)

if __name__ == '__main__':
    node = v.Node()
    for case in list(v.DOC['cases']):
        base = copy.deepcopy(v.DOC['builds'][case['build']])
        want = node.extent(int(case['address'], 16))
        for name, change in ((n, dict(c)) for n, c in VARIANTS):
            name = f"{case['build']}-{name}"
            rename = change.pop('rename', None) if isinstance(change, dict) else None
            symbol = case['symbol'].replace(*rename) if rename else case['symbol']
            v.DOC['builds'][name] = {**base, **change}
            built = v.rebuild(name)
            bodies = [f for nm, l in built.items() if re.search(symbol, nm) for f in l]
            v.need(bodies, name, 'does not compile the function')
            passed = 0
            for f in bodies:
                try:
                    v.compare(node, case, f)
                    passed += 1
                except SystemExit:
                    pass
            v.need(not passed, name, 'passes the comparison')
            print(case['address'], name, 'function', sorted(len(f['body']) for f in bodies), 'bytes; node', want, '; comparison rejected')
