"""Reject source changes away from the target's predicates and capture mode."""
import census as c

src = (c.HERE / 'probe.rs').read_text()
for va, before, after in [
    (c.GUARD, 'chain == 3', 'chain == 2'),
    (c.GUARD, 'padding: [u64; 10]', 'padding: [u64; 11]'),
    (c.CURRENT, 'k != actor', 'k == actor'),
    (c.CURRENT, 'find(move |k|', 'find(|k|'),
]:
    c.check(src.count(before) == 1, before)
    body = c.build(src.replace(before, after).encode())[0][va][0]
    row = next(r for r in c.json.loads((c.HERE / 'census.json').read_bytes())['records'] if r['start'] == va)
    raw = bytes.fromhex(row['raw'])
    mask = {i for off, *_ in row['fields'] for i in range(off, off+4)}
    diff = [i for i,(a,b) in enumerate(zip(raw,body)) if i not in mask and a != b]
    c.check(len(body) != len(raw) or diff, 'unexpected match')
    print('REJECT', hex(va), after, len(body), 'first unmasked difference', diff[:1], c.sha(body))
