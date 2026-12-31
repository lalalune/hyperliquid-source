"""Rebuild the HIP-3 association loops and compare complete node #115 FDEs with every destination resolved.

Reuses the relocation resolver of identity-batch-4 and the caller index of identity-batch-5 with this packet's harness.
"""
import importlib.util, json, re, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-007-node115-dex-registry-identity-batch-4'))
import verify as b4
spec = importlib.util.spec_from_file_location('b5', HERE.parent / 'RE-007-node115-dex-registry-identity-batch-5/verify.py')
b5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b5)
bp, digest = b4.bp, b4.digest
b4.HERE = b5.HERE = HERE  # build this packet's harness; leave its own windows out of the caller index

LIB = 'vendored-crates'
ASSOC = r'dex_codec115\.\.assoc\.\.Assoc\$LT\$K\$C\$V\$GT\$.*9serialize'
SEQ = r'(?:rmp_serde\.\.encode\.\.Serializer.*|^_ZN10serde_core3ser10Serializer)11collect_seq'
# cfg, codegen units -> (symbol pattern, dependency or None for first-party) -> FDEs
PLAN = [('early', 5, {
    (SEQ, LIB): '224b690:1731 221cc90:1371',
    (r'^_ZN10serde_core3ser5impls72.*\$LP\$T0\$C\$T1\$RP\$\$GT\$9serialize', LIB): '2291710:690 41bf3a0:690 5315010:690 22896e0:536 5316400:536',
    (ASSOC, None): '2d578d0:218 3c6f4e0:218 4da9950:218',
}), ('others', 5, {(SEQ, LIB): '4141c40:1731'}),
   ('others', 32, {(SEQ, LIB): '52c3df0:1983 528f9b0:1596', (r'rmp_serde\.\.encode\.\.MaybeUnknownLengthCompound.*SerializeSeq\$GT\$17serialize_element', LIB): '5306260:559'})]


def main():
    t, rows, blob, controls = b4.Target(), [], bytearray(), 0
    text = next(s for s in t.secs if s['name'] == '.text')
    called = b5.callers(t, pinned=False)
    # Library helpers of batches 5 to 7 were each reached from a matched dex-registry encoder; follow their calls too.
    for n in '567':
        for r in json.loads((HERE.parent / f'RE-007-node115-dex-registry-identity-batch-{n}/records.json').read_text())['records']:
            for y in r['relocations']:
                if y['role'] == 'function': called.setdefault(int(y['function'], 16), set()).add(r['start'])
    called = b5.pin(called)
    (b4.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=b4.ROOT / 'work') as tmp:
        cmd = b4.rustc_command(str(Path(tmp) / 'cargo'))
        for i, (cfg, units, groups) in enumerate(PLAN):
            built = b4.build(cmd, Path(tmp) / str(i), cfg, units)
            defs = {y[0]: (o, *y[2:]) for o in built for y in o.sym if y[0] and y[2] and y[2] < 0xff00}
            for (pattern, dep), spec in groups.items():
                for item in spec.split():
                    start, size = int(item.split(':')[0], 16), int(item.split(':')[1])
                    body, hits, errs = t.read(start, size), [], set()
                    for o in built:
                        for name, st, sx, val, sz in o.sym:
                            if st != 2 or not sx or sz != size or val or not re.search(pattern, name): continue
                            src = o.data(sx)
                            masked = {k for r in o.rel.get(sx, []) for k in range(r[0], r[0] + 4)}
                            if any(src[k] != body[k] for k in range(size) if k not in masked): continue
                            try: hits.append((name, o, sx) + b4.check(t, defs, o, sx, start, size, body))
                            except ValueError as e: errs.add(str(e))
                    bp.require(hits, f'{start:#x} no match: {errs}')
                    bp.require(len({h[3] for h in hits}) == 1, f'{start:#x} ambiguous')
                    name, o, sx, src, rels, stats = min(hits, key=b4.order)
                    for n, j in [(size + 1, None), (size, 0)] + [(size, r['offset']) for r in rels]:
                        d = bytearray(body)
                        if j is not None: d[j] ^= 1
                        try: b4.check(t, defs, o, sx, start, n, bytes(d))
                        except ValueError: controls += 1; continue
                        raise SystemExit(f'missed corruption {start:#x} {n} {j}')
                    row = dict(start=start, end=start + size, va=hex(start), cfg=cfg, codegen_units=units, symbol=name, equal_instantiations=len(hits),
                               dex_registry_callers=[hex(x) for x in sorted(called.get(start, ()))], file_offset=text['offset'] + start - text['address'],
                               source_offset=len(blob), source_body_sha256=digest(src), target_body_sha256=digest(body), relocations=rels, **stats)
                    if dep: row['dependency'] = dep
                    rows.append(row); blob.extend(src)
    # Each function is reached from a registered dex-registry encoder, possibly through other functions here.
    linked = {r['va'] for r in rows if r['dex_registry_callers']}
    while True:
        more = {y.get('function') for r in rows if r['va'] in linked for y in r['relocations']} & {r['va'] for r in rows} - linked
        if not more: break
        linked |= more
    for r in rows:
        r['helper_callers'] = [x['va'] for x in rows if x is not r and any(y.get('function') == r['va'] for y in x['relocations'])]
        bp.require(r['va'] in linked, f"{r['va']} is not reached from a matched dex-registry encoder")
    result = dict(work_item=HERE.name, target_sha256=b4.SHA, records=rows, totals=bp.summarize(rows),
                  first_party=bp.summarize([r for r in rows if 'dependency' not in r]))
    for path, data in [(HERE / 'records.json', b4.stable(json.dumps(result, indent=1, sort_keys=True) + '\n').encode()), (HERE / 'bodies.bin', bytes(blob))]:
        if '--write' in sys.argv: path.write_bytes(data)
        else: bp.require(path.read_bytes() == data, 'stale ' + path.name)
    print(HERE.name, len(rows), 'FDEs', result['totals'], 'first-party', result['first_party'], controls, 'controls rejected')


if __name__ == '__main__':
    main()
