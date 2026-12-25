"""RE-002 #11364. Bind individual placements, including code twins."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
import unwind_compare_115 as u

W = Path('research/work-items')
SOURCE = W / 'RE-001-node115-foundation-l1-map-serde-visitors'
OUT = Path('work/i11364/out/x86_64-unknown-linux-gnu/release/deps')


def digest(data):
    return sha256(data).hexdigest()


def compare():
    target = u.load_target()
    census = json.loads((SOURCE / 'census.json').read_bytes())
    assert census['target_sha256'] == u.SHA256
    registry = json.loads(Path('research/byte-windows/fp-foundation.json').read_bytes())
    starts = {int(r['start'], 16) if isinstance(r['start'], str) else r['start']
              for r in registry['windows'] if str(SOURCE) in r['evidence']}
    prior = {int(line.split()[0], 16) for name in
             ('RE-002-node115-unwind-comparison', 'RE-002-i11364-build-variants')
             for line in (W / name / 'results.tsv').read_text().splitlines()[1:]}
    rows = [r for r in census['windows'] if r['start'] not in prior]
    assert {r['start'] for r in rows} <= starts
    wanted = {r['body_sha256'] for r in rows}
    index = defaultdict(list)
    for path in sorted(OUT.glob('*.alt_state_decode*-*.rcgu.o.rcgu.o')):
        obj = u.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            body, fields = obj.body(sec, off, size)
            key = digest(body)
            if key in wanted:
                index[key].append((obj, names, sec, off, body, fields))
    counts = Counter()
    print('RE-002 #11364', u.SHA256, 'prior', len(census['windows']) - len(rows))
    for row in rows:
        a = row['start']
        want = target.frame(a)
        code = target.body(a, want['range'])
        assert a + len(code) == row['end'] and digest(code) == row['target_body_sha256']
        matches = []
        for obj, names, sec, off, body, fields in index[row['body_sha256']]:
            rel = [(at-off, k, add) for at, (k, sym, add) in sorted(obj.relocations(sec).items())
                   if off <= at < off + len(body)]
            if rel != [(r['offset'], r['type'], r['addend']) for r in row['relocations']]:
                continue
            assert all(k in (2, 4, 9) and 0 < x <= len(code) - 4 for x, k, _ in rel)
            assert u.same_code(body, fields, code) and obj.relaxed(sec, off, body, code)
            assert not u.same_code(body, fields, bytes([code[0] ^ 1]) + code[1:])
            assert not u.same_code(body, fields, code[:-1])
            have = obj.frame(sec, off)
            i, pos, end, (cie, _), _ = obj._sites[sec, off]
            table = b''
            if have['lsda'] is not None:
                j, at = obj.place(obj.relocations(i)[pos + 17])
                table = obj.section(j)[at:at+len(have['lsda'])]
            raw = [cie, obj.section(i)[pos:end], table]
            matches.append((have, raw, names))
        assert matches, hex(a)
        have, raw, _ = matches[0]
        assert all(h == have and r[0] == raw[0] and r[2] == raw[2] for h, r, _ in matches)
        result = u.cause(have, want)
        assert have["sites"] == want["sites"] and have["filters"] == want["filters"]
        assert result in ("equal", "padding"), (hex(a), result)
        if result == "padding":
            short, long = sorted([have["cfa"], want["cfa"]], key=len)
            assert long == short + bytes(4)
        native = [target._record_bytes(want[k]) for k in ('cie_va', 'fde')]
        table = b''
        if want['lsda'] is not None:
            at = target._offset('.gcc_except_table', want['lsda_va'])
            table = target.data[at:at+len(want['lsda'])]
            assert not want['types'] and not have['types'] and table == want['lsda']
            assert raw[2] == have['lsda']
            bad = dict(have, lsda=table[:-1] + bytes([table[-1] ^ 1]))
            assert 'lsda' in u.differences(bad, want)
        assert 'cfa' in u.differences(dict(have, cfa=want['cfa'][:-1]), want)
        counts[result] += 1
        counts['bytes'] += len(code)
        counts["masks"] += len(row["relocations"])
        counts["raw_equal_functions"] += body == code
        counts['raw_equal_bytes'] += sum(x == y for x, y in zip(body, code))
        counts['tables'] += bool(table)
        counts['sites'] += len(want['sites'] or [])
        print(json.dumps(dict(start=hex(a), result=result, diff=u.differences(have, want),
                              va=[want[k] for k in ('cie_va', 'fde', 'lsda_va')],
                              native=[x.hex() for x in native+[table]],
                              objects=[[x.hex() for x in r] for _, r, _ in matches],
                              symbols=[n for _, _, n in matches], personality=have['personality'],
                              filters=want['filters'], sites=want['sites']), separators=(',', ':')))
    assert len(rows) == 206 and counts["equal"] == 205 and counts["tables"] == 204
    print(dict(counts))


if __name__ == '__main__':
    compare()
