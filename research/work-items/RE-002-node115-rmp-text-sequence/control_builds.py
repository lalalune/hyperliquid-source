#!/usr/bin/env python3
"""The compared function under builds of this harness that drop one build device each. Static; nothing is run.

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
    ('units16', dict(units=16)),                                       # both devices, 16 units
    ('nohand4', dict(cargo=['--features', 'ballast'])),                # no second user of `UnknownLengthCompound::from`
    ('noballast4', dict(cargo=['--features', 'byhand'])),              # `write_str` in another unit than `collect_seq`
    ('plain16', dict(units=16, cargo=[])),                             # neither device
)

if __name__ == '__main__':
    base = copy.deepcopy(v.DOC['builds']['main'])
    node = v.Node()
    case = v.DOC['cases'][0]
    want = node.extent(int(case['address'], 16))
    for name, change in VARIANTS:
        v.DOC['builds'][name] = {**base, **change}
        built = v.rebuild(name)
        bodies = [f for nm, l in built.items() if re.search(case['symbol'], nm) for f in l]
        v.need(bodies, name, 'does not compile the function')
        passed = 0
        for f in bodies:
            try:
                v.compare(node, case, f)
                passed += 1
            except SystemExit:
                pass
        v.need(not passed, name, 'passes the comparison')
        print(name, 'function', sorted(len(f['body']) for f in bodies), 'bytes; node', want, '; comparison rejected')
