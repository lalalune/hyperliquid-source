"""Replay withdrawal limit and self reserve casts against decoded gate output."""
from itertools import product
from pathlib import Path
import runpy
import sys
import vault_withdraw_gate_115 as v

prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tag-width/replay.py'))
shares = [0.5, 1., 2., 1e10, sys.float_info.max, float('inf'), float('-inf'), float('nan')]
rows = list(product([0,1],[0],[0],[0,1],map(v.bits64,shares),[0,1],
                    [200000000,v.I64_MAX-1,v.I64_MAX-5000000],[10**9,v.I64_MAX],[0,1]))
out = prior['compare'](rows)
by_row = dict(zip(rows,out))
for own in [0,1]:
    changed = 0
    for r,result in by_row.items():
        if r[5]==own and r[4] in (v.bits64(sys.float_info.max),v.bits64(float('inf'))):
            changed += result!=by_row[(*r[:4],v.bits64(1e10),*r[5:])]
    print('finite saturation instead of nonfinite reset, self', own, 'changed', changed)
    assert changed

# Invert just one signed magnitude branch at a time in decoder memory.
image = v.load_image()
for site, own, amount in [(0x44abbe9,False,v.I64_MAX-1),(0x44abdce,True,200000000)]:
    c = v.good_case(avail={v.key_n(50):amount})
    if own:
        c.self_key = c.search
    c.entries = [(k,v.make_record(v.bits64(sys.float_info.max),(730000,100,5),bytes(28))) for k,_ in c.entries]
    baseline = v.Harness(image).run(c)[1][0]
    mutated = v.Harness(image,{site:0x7e}).run(c)[1][0]
    print(hex(site),'jg -> jle',baseline,mutated)
    assert baseline != mutated
