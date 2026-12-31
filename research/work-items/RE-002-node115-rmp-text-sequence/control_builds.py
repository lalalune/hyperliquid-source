#!/usr/bin/env python3
"""The compared functions under builds of their harness that drop one build device each. Static; nothing is run.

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
    ('noballast4', dict(cargo=['--features', 'byhand'])),              # `write_str` in another unit than the list writer
    ('plain16', dict(units=16, cargo=[])),                             # neither device
)
BUFFER = (
    ('nohand', dict(cargo=['--features', 'ballast,strext,growext'])),   # no second user of `UnknownLengthCompound::from`
    ('nostrext', dict(cargo=['--features', 'ballast,byhand,growext'])), # the vector text writer has one caller
    ('nogrow', dict(cargo=['--features', 'ballast,byhand,strext'])),    # every `reserve` caller has byte elements
    ('noballast', dict(cargo=['--features', 'byhand,strext,growext'])), # no ballast
    ('plain16', dict(units=16, cargo=[])),                              # no device
)

if __name__ == '__main__':
    node = v.Node()
    for case in list(v.DOC['cases']):
        base = copy.deepcopy(v.DOC['builds'][case['build']])
        want = node.extent(int(case['address'], 16))
        for name, change in (BUFFER if case['build'] == 'pairs-buffer' else VARIANTS):
            name = f"{case['build']}-{name}"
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
            print(case['address'], name, 'function', sorted(len(f['body']) for f in bodies), 'bytes; node', want, '; comparison rejected')
