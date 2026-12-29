#!/usr/bin/env python3
"""Sizes of the compared reader under builds of this harness that drop one build device each. Static; nothing is run.

control_builds.py     build the four variants below (work/hlm-target unless HLM_TARGET is set) and print the sizes
"""
import copy, importlib.util, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('packet_verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(spec)
sys.modules['packet_verify'] = v
spec.loader.exec_module(v)

PLAIN = ['--no-default-features', '--features', 'json,bole,second']
VARIANTS = (
    ('plain16', dict(units=16, flags=[], cargo=PLAIN)),      # the harness as RE-010-node115-abci-bole-pool-json builds it
    ('ballast16', dict(units=16)),                           # both devices, 16 units
    ('nofiller3', dict(flags=[])),                           # 3 units without the filler module
    ('noballast3', dict(cargo=PLAIN)),                       # 3 units without the ballast of `exch`
)

if __name__ == '__main__':
    base = copy.deepcopy(v.DOC['builds']['main'])
    want = v.Node().extent(int(v.DOC['cases'][0]['address'], 16))
    for name, change in VARIANTS:
        v.DOC['builds'][name] = {**base, **change}
        built = v.rebuild(name)
        sizes = sorted({len(f['body']) for nm, l in built.items() if re.search(v.DOC['cases'][0]['symbol'], nm) for f in l})
        v.need(sizes and want not in sizes, name, 'gives the size of the node', sizes)
        print(name, 'reader', sizes, 'bytes; node', want)
