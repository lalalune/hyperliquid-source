"""MIT. Which order drop-glue form does the unchanged ws-thinlto harness emit (node #115)?

Usage (repo root, needs cargo +1.95.0 and the locked harness dependencies, offline):
  python3 research/work-items/RE-006-node115-link-cgu-a-twins/dropglue.py
Builds research/work-items/RE-006-node115-orderbook-ws-thinlto/harness with its own profile into a
temporary directory (no execution of any captured binary) and compares the harness symbol
core::ptr::drop_in_place<hl_re006_ob_l1::order::Order> with the two order-drop callees of the
Slab::link twins: 0x243a3b0 (called by the cgu_a pair) and 0x5957f70 (called by the cgu_b pair).
It also checks the direct E8 call edges and lists every other 62-byte .text FDE that the same body
relocation-qualifies against (same machine code, no attribution claimed).
"""
import importlib.util
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    'obws_census', ROOT / 'research/work-items/RE-006-node115-orderbook-ws-thinlto/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

LINKS = {0x23CD2D0: 0x243A3B0, 0x23CD700: 0x243A3B0, 0x58DF360: 0x5957F70, 0x58DF790: 0x5957F70}
SYMBOL = 'drop_in_place$LT$hl_re006_ob_l1..order..Order$GT$'


def calls(data, text, s, e):
    b = census.tbytes(data, text, s, e)
    out = set()
    for i in range(len(b) - 4):
        if b[i] == 0xE8:
            out.add(s + i + 5 + struct.unpack('<i', b[i + 1:i + 5])[0])
    return out


def main():
    data, text, ends = census.load_target()
    print('target sha256 ok')
    for link, drop in sorted(LINKS.items()):
        print(f'call edge {link:#x} -> {drop:#x}: {drop in calls(data, text, link, ends[link])}')
    with tempfile.TemporaryDirectory(prefix='re006-dropglue-') as tmp:
        fns = census.build(tmp)
    hits = [(s, b, r) for s, b, r in fns if SYMBOL in s]
    if not hits:
        raise SystemExit('no drop_in_place<Order> body in the harness build')
    sym, body, rels = hits[0]
    print(f'built {sym} {len(body)} B, relocations {[(r["offset"], r["kind"]) for r in rels]}')
    for t in (0x243A3B0, 0x5957F70):
        tgt = census.tbytes(data, text, t, ends[t])
        if len(tgt) != len(body):
            print(f'{t:#x}: {len(tgt)} B, size differs from the built {len(body)} B: no match')
            continue
        res = byte_progress.compare(body, tgt, rels)
        print(f'{t:#x}: {len(tgt)} B, relocation_qualified={res["relocation_qualified"]} '
              f'raw_equal={body == tgt} relocation_field_bytes={4 * len(rels)}')
    same = []
    for s, e in sorted(ends.items()):
        if e - s == len(body) and s != 0x243A3B0:
            if byte_progress.compare(body, census.tbytes(data, text, s, e), rels)['relocation_qualified']:
                same.append(s)
    print(f'other {len(body)}-byte .text FDEs the same body relocation-qualifies against: {len(same)}')
    print(' '.join(f'{s:#x}' for s in same))


if __name__ == '__main__':
    main()
