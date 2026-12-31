#!/usr/bin/env python3
"""The compared function under builds of its harness that change one property each. Static; nothing is run.

control_builds.py     build the variants below (work/hlm-target unless HLM_TARGET is set); each must fail the comparison
"""
import copy, importlib.util, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('packet_verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(spec)
sys.modules['packet_verify'] = v
spec.loader.exec_module(v)

VARIANTS = (
    ('noother', dict(cargo=['--bin', 'keyed'])),                                 # no second map in a flattened struct
    # the identifier itself as the key; the type argument in the symbol is then `Hash`
    ('barekey', dict(cargo=['--bin', 'keyed', '--features', 'other,barekey'], rename=('7HashKey', '4Hash'))),
    ('opaque', dict(cargo=['--bin', 'keyed', '--features', 'other,opaque'])),    # value writer never opened in its caller
    ('units2', dict(units=2)),                                                   # same source, 2 units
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
