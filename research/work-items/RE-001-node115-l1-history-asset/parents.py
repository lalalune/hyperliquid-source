"""Check whether the enclosing any_inner bodies match in the same builds."""
from visitors import (CASES, HERE, ROOT, WORK, tr, own, check, symbols, sha, read, extract,
                      record, dest, save, json)
from tracker import ELFFile


def parents(folder):
    results = {}
    for path in sorted(folder.glob('seqmap_json_visitors-*.rcgu.o')):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
        obj = ELFFile.load_from_path(str(path))
        for s in symbols(obj).iter_symbols():
            if not s['st_size'] or '9any_inner' not in s.name:
                continue
            for a, (component, ty, _, caller) in CASES.items():
                if ty not in s.name or '10VecVisitor' in s.name or '13ReadRefReader' not in s.name:
                    continue
                check(component not in results, 'duplicate')
                b, rel = extract(obj, s)
                n = tr.ends[caller]-caller
                t = read(caller, n)
                expected = json.loads((HERE/component/'comparison.json').read_bytes())['records'][0]
                edge, = [r for r in rel if r['symbol'].removeprefix('.text.') == expected['symbol']]
                if n == len(b):
                    check(dest(t, caller, edge['offset']) == a, 'asset call')
                    item = record(caller, obj, s)
                else:
                    check(component == 'exchange' and (n,len(b)) == (11458,11449), 'negative extent')
                    item = dict(start=caller, end=tr.ends[caller], symbol=s.name, source_hex=b.hex(),
                                target_hex=t.hex(), relocations=rel, comparison='extent mismatch')
                item['visitor_operand'] = edge['offset']
                results[component] = item
    check(results.keys() == {'exchange','assets'}, list(results))
    return results


if __name__ == '__main__':
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data) == own.SHA, 'node')
    tr.ends = dict(own.load_fdes(tr.im.data))
    first, second = [(ROOT/(WORK/(name+'.path')).read_text().strip()).resolve()
                     for name in ('first','second')]
    result = parents(first/'release/deps')
    check(first != second and result == parents(second/'release/deps'), 'two builds')
    for c, r in sorted(result.items()):
        print(c, hex(r['start']), r['end']-r['start'], len(r['source_hex'])//2,
              r['visitor_operand'], r.get('raw_equal_bytes'), r.get('equal_non_relocation_bytes'))
    save('parents.json', (json.dumps(dict(sha256=own.SHA, callers=result), indent=2, sort_keys=True)+'\n').encode())
