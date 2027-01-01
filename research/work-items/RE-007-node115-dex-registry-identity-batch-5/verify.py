"""Compare further deploy-action encoders and the helpers called by matched dex-registry encoders.

Reuses the harness and the relocation resolver of identity-batch-4.
"""
import json, re, struct, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
B4 = HERE.parent / 'RE-007-node115-dex-registry-identity-batch-4'
sys.path.insert(0, str(B4))
import verify as b4
bp, digest = b4.bp, b4.digest

ACT = r'Serialize\$u20\$for\$u20\$dex_codec115\.\.Hip3DeployAction\$GT\$9serialize'
# (symbol pattern, dependency or None for first-party) -> FDEs
PLAN = [('cap_const,ss_main', 8, {
    (ACT, None): '2bc8a50:785 2edf260:1815 44a5080:2280',
    (r'^_ZN12dex_codec1159cap_field', None): '44f7850:145',
    (r'drop_in_place\$LT\$dex_codec115\.\.assoc\.\.Assoc\$LT\$primitive_types\.\.H160', None): '26aab90:46 4e4f3b0:46',
    (r'rmp_serde\.\.encode\.\.Compound.*SerializeStructVariant\$GT\$15serialize_field', 'vendored-crates'): '21f4640:87 21f50a0:87 52706f0:87 5271670:87',
    (r'rmp_serde\.\.encode\.\.Serializer.*14serialize_some', 'vendored-crates'): '226a510:111 226a660:111 4199d50:111 4199dc0:111',
    (r'rmp_serde\.\.encode\.\.Serializer.*24serialize_newtype_struct', 'vendored-crates'): '226cf70:172 226f130:172 52f9680:172 52fd6d0:172',
    (r'^_ZN10serde_core3ser10Serializer11collect_str', 'vendored-crates'):
        '227e5c0:337 227e720:275 227e960:337 41b0a80:337 41b0e20:337 5307050:275 5307170:337 5307510:337',
    (r'^_ZN10serde_core3ser12SerializeMap15serialize_entry', 'vendored-crates'): '25b0940:254 46576f0:254 5069810:254',
    (r'serde_json\.\.ser\.\.Serializer.*24serialize_struct_variant', 'vendored-crates'): '2b7bf40:694',
}), ('keyed,v1', 2, {
    (r'rmp_serde\.\.encode\.\.Compound.*SerializeStruct\$GT\$15serialize_field', 'vendored-crates'): '2cea800:92 44f9180:92 5678cd0:92',
})]


def pin(out):
    """Later packets may register more callers: a replay needs every recorded caller still present, and reports only those."""
    path = HERE / 'records.json'
    if '--write' in sys.argv or not path.is_file(): return out
    for r in json.loads(path.read_text())['records']:
        want = {int(x, 16) for x in r.get('dex_registry_callers', [])}
        bp.require(want <= out.get(r['start'], set()), f"{r['start']:#x} lost a recorded caller")
        out[r['start']] = want
    return out


def callers(t, pinned=True):
    """Direct callers among registered first-party dex-registry windows, from captured call/jump fields."""
    out = {}
    for w in bp.load_registry(b4.ROOT)['windows']:
        if w['component'] != 'dex-registry' or 'dependency' in w or HERE.name in w['evidence']: continue
        b = t.read(w['start'], w['end'] - w['start'])
        ref = w.get('relocations')
        rows = json.loads((b4.ROOT / ref['path']).read_text()) if ref and ref['path'] not in cache else cache.get(ref and ref['path'])
        if ref: cache[ref['path']] = rows
        for p in (ref or {}).get('pointer', []): rows = rows[p]
        for r in rows or []:
            off = r['offset']
            if b[off - 1] in (0xe8, 0xe9):
                out.setdefault(w['start'] + off + 4 + struct.unpack_from('<i', b, off)[0], set()).add(w['start'])
    return pin(out) if pinned else out


cache = {}


def main():
    t, rows, blob, controls = b4.Target(), [], bytearray(), 0
    text = next(s for s in t.secs if s['name'] == '.text')
    called = callers(t)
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
                    by = sorted(called.get(start, ()))
                    row = dict(start=start, end=start + size, va=hex(start), cfg=cfg, codegen_units=units, symbol=name, equal_instantiations=len(hits),
                               dex_registry_callers=[hex(x) for x in by], file_offset=text['offset'] + start - text['address'], source_offset=len(blob),
                               source_body_sha256=digest(src), target_body_sha256=digest(body), relocations=rels, **stats)
                    if dep: row['dependency'] = dep
                    rows.append(row); blob.extend(src)
    # Each library helper is called by a matched encoder, or by a helper here that is.
    linked = {r['start'] for r in rows if r['dex_registry_callers'] or 'dependency' not in r}
    for r in rows:
        r['helper_callers'] = [x['va'] for x in rows if x is not r and x['start'] in linked and any(y.get('function') == r['va'] for y in x['relocations'])]
        bp.require(r['start'] in linked or r['helper_callers'], f"{r['va']} has no matched dex-registry caller")
    own = [r for r in rows if 'dependency' not in r]
    result = dict(work_item=HERE.name, target_sha256=b4.SHA, records=rows, totals=bp.summarize(rows), first_party=bp.summarize(own))
    for path, data in [(HERE / 'records.json', b4.stable(json.dumps(result, indent=1, sort_keys=True) + '\n').encode()), (HERE / 'bodies.bin', bytes(blob))]:
        if '--write' in sys.argv: path.write_bytes(data)
        else: bp.require(path.read_bytes() == data, 'stale ' + path.name)
    print(HERE.name, 'all', result['totals'], 'first-party', result['first_party'], controls, 'controls rejected')


if __name__ == '__main__':
    main()
