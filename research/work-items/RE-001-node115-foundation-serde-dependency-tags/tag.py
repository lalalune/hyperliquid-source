"""Tag foundation windows whose compiled symbol is a serde_json / rmp_serde deserializer monomorph with dependency vendored-crates (issue 3906).

Rule (AGENTS.md / swarm brief (i)): published-crate functions carry their dependency tag. Inside foundation, 872 windows
whose label is the compiled symbol of such a monomorph already carry dependency vendored-crates; this script lists the
foundation windows with the same label prefixes and no dependency tag, checks each against #115, and with --apply adds
the tag. Only the dependency field changes: ids, extents, labels, sources, relocations and match status stay.

Checks per window: (a) component foundation, no dependency, label starts with one of PREFIXES (the symbol of the
compiled body); (b) the #115 body at the extent has the registered target_body_sha256 when the window records one;
(c) the body makes at least one direct call (it is code, not a stub).
(default) print a summary.  --apply writes review.tsv, edits the shard text and appends moved-windows.tsv.
"""
import collections, csv, hashlib, json, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MOVED = ROOT / 'research/work-items/RE-001-node115-function-owners/moved-windows.tsv'
TAG = 'vendored-crates'
PREFIXES = ('<rmp_serde::decode::Deserializer', '<&mut serde_json::de::Deserializer', 'serde_json 1.0.154 StrRead deserialize_struct')
NL = chr(10)
# windows whose packet test pins the untagged state; left to that lane
EXCLUDE = {'node115-i3920-p05r-3fea760': 'kept: pinned untagged by tests/test_dex_registry_p05_second_rematch_115.py'}


def image():
    b = ELF.read_bytes()
    if hashlib.sha256(b).hexdigest() != SHA:
        raise ValueError('target digest')
    so, n = struct.unpack_from('<Q', b, 0x28)[0], struct.unpack_from('<H', b, 0x3c)[0]
    secs = [struct.unpack_from('<IIQQQQIIQQ', b, so + i * 64) for i in range(n)]

    def read(va, k):
        for s in secs:
            if s[3] and s[3] <= va < s[3] + s[5] and s[1] != 8:
                return b[va - s[3] + s[4]:va - s[3] + s[4] + k]
        return b''
    return read


def windows():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    for p in ['research/byte-windows.json'] + reg['shards']:
        for w in json.loads((ROOT / p).read_text()).get('windows', []):
            if w.get('target') == 'node115' and w.get('component') == 'foundation':
                yield p, w


def tag_text(path, wid):
    text = path.read_text()
    i = text.index('"id":"' + wid + '"')
    nxt = text.find('"id":', i + len(wid) + 6)
    nxt = len(text) if nxt < 0 else nxt
    seg = text[i:nxt]
    key = '"component":"foundation"'
    if seg.count(key) != 1 or '"dependency"' in seg:
        raise ValueError('component field of ' + wid)
    text = text[:i] + seg.replace(key, key + ',"dependency":"' + TAG + '"') + text[nxt:]
    before, after = json.loads(path.read_text()), json.loads(text)
    for w in before['windows']:
        if w['id'] == wid:
            w['dependency'] = TAG
    if before != after:
        raise ValueError('text edit changed more than one field: ' + wid)
    path.write_text(text)


def main():
    read = image()
    tagged = collections.Counter()
    rows = []
    for p, w in windows():
        lab = w.get('label', '')
        if not lab.startswith(PREFIXES):
            continue
        if w.get('dependency'):
            tagged[w['dependency']] += 1
            continue
        body = read(w['start'], w['end'] - w['start'])
        ok_sha = 'target_body_sha256' not in w or hashlib.sha256(body).hexdigest() == w['target_body_sha256']
        calls = body.count(bytes([0xe8]))
        verdict = EXCLUDE[w['id']] if w['id'] in EXCLUDE else 'tag' if ok_sha and calls else ('kept: body digest' if not ok_sha else 'kept: no call')
        rows.append(dict(start_va=hex(w['start']), size=w['end'] - w['start'], window_id=w['id'], shard=p,
                         prefix=[x for x in PREFIXES if lab.startswith(x)][0], verdict=verdict))
    print('foundation windows with these label prefixes already tagged:', dict(tagged))
    cols = ['start_va', 'size', 'window_id', 'shard', 'prefix', 'verdict']
    if '--apply' in sys.argv:
        with (PACKET / 'review.tsv').open('w', newline='') as fh:
            wr = csv.DictWriter(fh, cols, delimiter='\t', lineterminator=NL)
            wr.writeheader()
            wr.writerows(rows)
    ok = [r for r in rows if r['verdict'] == 'tag']
    print(len(ok), 'of', len(rows), 'untagged windows to tag,', sum(r['size'] for r in ok), 'B')
    print('by shard:', dict(collections.Counter(r['shard'] for r in ok)))
    if '--apply' in sys.argv:
        for r in ok:
            tag_text(ROOT / r['shard'], r['window_id'])
        with MOVED.open('a') as fh:
            fh.write(''.join('\t'.join([r['start_va'], r['window_id'], 'foundation', '', 'foundation', TAG, '']) + NL for r in ok))
        print('tagged', len(ok))


if __name__ == '__main__':
    main()
