"""Rebuild the JSON enum decoders and compare four complete node #115 FDEs.

Reuses the relocation resolver of identity-batch-4 with this packet's harness.
"""
import json, re, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-007-node115-dex-registry-identity-batch-4'))
import verify as b4
bp, digest = b4.bp, b4.digest
b4.HERE = HERE  # build this packet's harness
UNITS = 2
PLAN = {'DisabledState': (0x44a0eb0, 684), 'ShortMode': (0x44a2ed0, 720), 'TradingMode': (0x44a32a0, 720), 'StarAction': (0x44a3570, 815)}


def main():
    t, rows, blob, controls = b4.Target(), [], bytearray(), 0
    text = next(s for s in t.secs if s['name'] == '.text')
    (b4.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=b4.ROOT / 'work') as tmp:
        built = b4.build(b4.rustc_command(str(Path(tmp) / 'cargo')), Path(tmp) / 'out', 'packet', UNITS)
    defs = {y[0]: (o, *y[2:]) for o in built for y in o.sym if y[0] and y[2] and y[2] < 0xff00}
    for ty, (start, size) in PLAN.items():
        body, hits, errs = t.read(start, size), [], set()
        for o in built:
            for name, st, sx, val, sz in o.sym:
                if st != 2 or not sx or sz != size or val or not re.search(rf'{ty}\$GT\$11deserialize', name): continue
                try: hits.append((name, o, sx) + b4.check(t, defs, o, sx, start, size, body))
                except ValueError as e: errs.add(str(e))
        bp.require(hits and len({h[3] for h in hits}) == 1, f'{start:#x} no single match: {errs}')
        name, o, sx, src, rels, stats = min(hits, key=b4.order)
        for n, j in [(size + 1, None), (size, 0)] + [(size, r['offset']) for r in rels]:
            d = bytearray(body)
            if j is not None: d[j] ^= 1
            try: b4.check(t, defs, o, sx, start, n, bytes(d))
            except ValueError: controls += 1; continue
            raise SystemExit(f'missed corruption {start:#x} {n} {j}')
        rows.append(dict(start=start, end=start + size, va=hex(start), type=ty, codegen_units=UNITS, symbol=name,
                         file_offset=text['offset'] + start - text['address'], source_offset=len(blob),
                         source_body_sha256=digest(src), target_body_sha256=digest(body), relocations=rels, **stats))
        blob.extend(src)
    result = dict(work_item=HERE.name, target_sha256=b4.SHA, records=rows, totals=bp.summarize(rows))
    for path, data in [(HERE / 'records.json', b4.stable(json.dumps(result, indent=1, sort_keys=True) + '\n').encode()), (HERE / 'bodies.bin', bytes(blob))]:
        if '--write' in sys.argv: path.write_bytes(data)
        else: bp.require(path.read_bytes() == data, 'stale ' + path.name)
    print(HERE.name, result['totals'], controls, 'controls rejected')


if __name__ == '__main__':
    main()
