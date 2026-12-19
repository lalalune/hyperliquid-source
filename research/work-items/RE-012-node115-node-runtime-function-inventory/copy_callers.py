"""Callers of the 23 registered node-runtime windows that RE-001 owners.tsv.gz proves to be foundation copies (rule copy).

For each window: its registered id, the functions that call it, the owners.tsv.gz row of each caller, and the panic
Locations each caller loads. Run from this directory; it uses the RE-001 decode cache.
"""
import csv
import gzip
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OWNERS = HERE.parent / 'RE-001-node115-function-owners'
sys.path.insert(0, str(OWNERS))
import decode  # noqa: E402


# The 23 windows reviewed on 2026-12-18 (inventory.tsv set A, owners.tsv.gz class proved, owner component:foundation).
REVIEWED = (0x29f4ca0, 0x2ac02a0, 0x2c8f7c0, 0x2ca3780, 0x44df5b0, 0x44e5090, 0x4e4fb10, 0x4e52310, 0x4f2fb00, 0x4f304b0,
            0x4f31610, 0x4f31950, 0x4f32140, 0x4f32980, 0x4f35f00, 0x50ef6a0, 0x53d86e0, 0x53d8960, 0x562aa20, 0x563e320,
            0x5a451c0, 0x5a5aca0, 0x5b1b8a0)


def main():
    decode._start()
    image = decode._IMAGE
    functions = {f[0]: f for f in decode.load()}
    callers = {}
    for f in functions.values():
        for _, _, to in f[4]:
            callers.setdefault(to, set()).add(f[0])
    own = {}
    with gzip.open(OWNERS / 'owners.tsv.gz', 'rt') as fh:
        for r in csv.DictReader(fh, delimiter='\t'):
            own[int(r['start_va'], 16)] = r

    def locations(va):
        out = set()
        for _, kind, to in functions[va][5]:
            if kind == 'lea':
                loc = image.location(to)
                if loc:
                    out.add(loc[0])
        return sorted(out)

    for va in REVIEWED:
        o = own[va]
        print(f"{va:#x} {functions[va][1] - va} owners: {o['owner']} {o['rule']} ({o['evidence']})")
        for c in sorted(callers.get(va, ())):
            co = own.get(c, {})
            print(f"    caller {c:#x} {functions[c][1] - c} B owner {co.get('owner') or '-'} {co.get('class', '?')} {co.get('rule', '?')}; Locations {locations(c)}")
        if not callers.get(va):
            print('    no direct caller')


if __name__ == '__main__':
    main()
