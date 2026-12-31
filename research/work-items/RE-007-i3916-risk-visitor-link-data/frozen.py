'''RE-007 #3916: literal sections and jump tables of risk consumers, from the frozen compiler output of
RE-007-alt-serde-visitor-links (symbols.json, written there by extract.py from the twelve census harness builds).

For every registered risk code window of that packet with exactly one compiled symbol option, each PC32 field with
addend -4 (so it addresses offset 0 of its section) whose record is
  bytes  (a relocation-free .rodata input section, complete from offset 0), at least 8 bytes, or
  jump   (a .rodata section of PC32 cells against the function: [cell offset, case offset])
gives the #115 section address: consumer start + field offset + the displacement read at #115 minus the addend.
A literal pairs when the recorded bytes equal #115 there, without masks. A table pairs when the cells are contiguous
from 0 and each #115 cell equals the consumer start + case offset - table address. A pair is registered when no data
window covers any of its bytes and every registered code window referencing an address inside it is an untagged
risk window. No compiler runs here; the evidence is the frozen output committed by that packet.

  python3 frozen.py            recompute and check records.json, placed.bin and the shard
  python3 frozen.py --write    rewrite them and the evidence pins
The capture is read as data and never run.
'''
import argparse, bisect, collections, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SRC = 'research/work-items/RE-007-alt-serde-visitor-links/symbols.json'
SHARD = 'research/data-windows/fp-risk-visitor-link-data.json'
sys.path.insert(0, str(ROOT / 'research/work-items/RE-007-i3916-risk-jump-tables'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-007-i3916-risk-literals'))
import jt  # noqa: E402
import lit  # noqa: E402

MIN = 8


def sha(b):
    return hashlib.sha256(b).hexdigest()


def candidates(node):
    src = json.loads((ROOT / SRC).read_text())
    code = {}
    import byte_progress
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            code.setdefault(w['id'], w)
    found = {}
    for w in src['windows']:
        reg = code.get(w['id'])
        if not reg or reg['component'] != 'risk' or reg.get('dependency') or len(w['options']) != 1:
            continue
        start = reg['start']
        for f in w['options'][0]['fields']:
            if f['kind'] != 2 or f['addend'] != -4 or not ('bytes' in f or 'jump' in f):
                continue
            disp = struct.unpack('<i', node.read(start + f['offset'], 4))[0]
            va = start + f['offset'] + disp - f['addend']
            if 'bytes' in f:
                body = bytes.fromhex(f['bytes'])
                if len(body) < MIN:
                    continue
                kind, equal = 'literal', node.read(va, len(body)) == body
                case = None
            else:
                cells = f['jump']
                if [c[0] for c in cells] != list(range(0, 4 * len(cells), 4)):
                    continue
                body = struct.pack('<%di' % len(cells), *[start + c[1] - va for c in cells])
                kind, equal = 'jump table', node.read(va, len(body)) == body
                case = [c[1] for c in cells]
            row = found.setdefault((va, len(body)), dict(address=hex(va), size=len(body), kind=kind, case_offsets=case,
                                                         compiled_sha256=sha(body), body=body, consumers=[], equal=True))
            if kind == 'jump table' and row['case_offsets'] != case:
                row['equal'] = False
            row['equal'] = row['equal'] and equal and row['compiled_sha256'] == sha(body)
            if w['id'] not in row['consumers']:
                row['consumers'].append(w['id'])
    return [found[k] for k in sorted(found)]


def compute():
    node = jt.Node()
    rows = candidates(node)
    lit.SHARD = SHARD  # every other shard, including RE-007-i3916-risk-literals, counts as covering
    dws = lit.data_windows()
    los = [d[0] for d in dws]
    refs, code = lit.readers()
    keys = [r[0] for r in refs]
    taken, blob = [], b''
    for r in rows:
        a, b = int(r['address'], 16), int(r['address'], 16) + r['size']
        i = bisect.bisect_right(los, b - 1) - 1
        r['covered_by'] = dws[i][2] if i >= 0 and dws[i][1] > a else None
        fs = sorted({f for _, f in refs[bisect.bisect_left(keys, a):bisect.bisect_left(keys, b)]})
        r['readers'] = [dict(start=hex(f), window=code.get(f, (None, None))[0], component=code.get(f, (None, None))[1]) for f in fs]
        r['risk_only'] = bool(fs) and all(code.get(f, (None, None))[1] == 'risk' for f in fs)
        clash = any(a < e and s < b for s, e in taken)
        r['registered'] = r['equal'] and r['covered_by'] is None and r['risk_only'] and not clash
        body = r.pop('body')
        if r['registered']:
            taken.append((a, b))
            r['source_offset'] = len(blob)
            blob += body
    return rows, blob


def shard(rows):
    out = []
    for r in rows:
        if not r['registered']:
            continue
        a = int(r['address'], 16)
        lit_kind = r['kind'] == 'literal'
        out.append(dict(id='node115-risk-vlink-%s-%x' % ('literal' if lit_kind else 'jump-table', a), target='node115', component='risk',
                        label='%s read by %s (%d B)' % (r['kind'], ', '.join(r['consumers'][:3]) + (' +%d' % (len(r['consumers']) - 3) if len(r['consumers']) > 3 else ''), r['size']),
                        section='.rodata', address=a, size=r['size'], target_body_sha256=r['compiled_sha256'],
                        source=dict(path=REL + '/placed.bin', encoding='binary', offset=r['source_offset'], length=r['size'],
                                    body_sha256=r['compiled_sha256']),
                        source_kind=('rustc 1.95.0 relocation-free .rodata input section' if lit_kind else
                                     'rustc 1.95.0 jump table (PC32 cells against the consumer), placed at #115 VAs')
                                    + ' recorded in RE-007-alt-serde-visitor-links/symbols.json',
                        boundary_basis='Complete .rodata input section addressed at offset 0 by the compiled consumer',
                        evidence=REL + '/records.json', relocations=None))
    return dict(schema_version=1, windows=[], data_windows=out)


def check_recorded(rows):
    """Verify all 137 #115 candidate measurements and every registered section against #115, placed.bin and the shard.

    Holds when later commits register unrelated data windows or move other code windows to risk;
    any change to a candidate's #115 bytes/consumers or any conflict/owner loss on a registered section fails.
    """
    saved_doc = json.loads((HERE / 'records.json').read_text())
    if saved_doc['target_sha256'] != jt.SHA or saved_doc['source_sha256'] != sha((ROOT / SRC).read_bytes()):
        raise SystemExit('records.json header differs from the recomputation')
    saved_rows = saved_doc['sections']
    if len(saved_rows) != len(rows):
        raise SystemExit('candidate count differs from records.json')
    live_by_key = {(r['address'], r['size']): r for r in rows}
    node = jt.Node()
    blob = (HERE / 'placed.bin').read_bytes()
    expected_offset = 0
    for sr in saved_rows:
        lr = live_by_key.get((sr['address'], sr['size']))
        if lr is None:
            raise SystemExit('missing candidate %s (%d B)' % (sr['address'], sr['size']))
        for field in ('address', 'size', 'kind', 'case_offsets', 'compiled_sha256', 'consumers', 'equal'):
            if lr[field] != sr[field]:
                raise SystemExit('candidate %s field %s differs from recomputation' % (sr['address'], field))
        if sr['registered']:
            if not (lr['equal'] and lr['covered_by'] is None and lr['risk_only']):
                raise SystemExit('registered section %s no longer satisfies #115/ownership/disjointness' % sr['address'])
            if sr['source_offset'] != expected_offset:
                raise SystemExit('registered section %s source_offset drift' % sr['address'])
            part = blob[expected_offset:expected_offset + sr['size']]
            if len(part) != sr['size'] or sha(part) != sr['compiled_sha256'] or node.read(int(sr['address'], 16), sr['size']) != part:
                raise SystemExit('registered section %s bytes differ from placed.bin or #115' % sr['address'])
            expected_offset += sr['size']
    if expected_offset != len(blob):
        raise SystemExit('placed.bin length differs from registered sections')
    expected_shard = json.dumps(shard(saved_rows), indent=1, sort_keys=True) + '\n'
    if (ROOT / SHARD).read_text() != expected_shard:
        raise SystemExit('shard differs from records.json')
    return saved_rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    rows, blob = compute()
    if args.write:
        records = json.dumps(dict(target_sha256=jt.SHA, issue=3916, source=SRC, source_sha256=sha((ROOT / SRC).read_bytes()),
                                  minimum_literal_bytes=MIN, sections=rows), indent=1, sort_keys=True) + '\n'
        doc = json.dumps(shard(rows), indent=1, sort_keys=True) + '\n'
        (HERE / 'records.json').write_text(records)
        (HERE / 'placed.bin').write_bytes(blob)
        (ROOT / SHARD).write_text(doc)
        path = ROOT / 'research/data-windows.json'
        reg = json.loads(path.read_text())
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        for name in ('records.json', 'placed.bin'):
            reg['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, indent=2, sort_keys=True) + '\n')
        report_rows = rows
    else:
        report_rows = check_recorded(rows)
    c = collections.Counter()
    for r in report_rows:
        k = r['kind']
        c[k + ' candidates'] += 1
        c[k + ' equal'] += r['equal']
        c[k + ' covered'] += r['equal'] and r['covered_by'] is not None
        c[k + ' other readers'] += r['equal'] and r['covered_by'] is None and not r['risk_only']
        c[k + ' registered'] += r['registered']
        c[k + ' registered bytes'] += r['size'] if r['registered'] else 0
    for k in sorted(c):
        print(k, c[k])
    for r in report_rows:
        if not r['equal']:
            print('differs', r['kind'], r['address'], r['size'], r['consumers'][:2])


if __name__ == '__main__':
    main()
