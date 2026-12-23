"""Give each RE-001 jump-table or literal data window the owner of the one function that uses it (staking side only).

The four RE-001 .rodata packets took a table's component from its consumer's code window when they were
registered. Code windows moved later; this script finds tables whose consumer now has another owner, where
either side is staking, and (with --write) moves them to the shard of the consumer's owner. Without --write it
checks that every row of moves.tsv sits where moves.tsv says and prints the remaining mismatches.
"""
import argparse
import bisect
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp

INDEX = 'research/data-windows.json'
PACKETS = {
    'RE-001-node115-rust-switch-rodata': 'rust-switch',
    'RE-001-node115-rust-dispatch-rodata': 'rust-dispatch',
    'RE-001-node115-rust-vendor-switch-rodata': 'rust-wave',
    'RE-001-node115-decoder-switch-rodata': 'decoder-switch',
    'RE-001-node115-rust-literal-rodata': 'rust-literal',
    'RE-001-node115-decoder-literal-rodata': 'decoder-literal',
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def code_owner():
    ws = [w for w in bp.load_registry(ROOT, 'research/byte-windows.json')['windows'] if w['target'] == 'node115']
    return {w['start']: (w['component'], w.get('dependency')) for w in ws}


def evidence(name):
    return 'research/work-items/%s/records.json' % name


def scan():
    owners = code_owner()
    index = json.loads((ROOT / INDEX).read_bytes())
    consumers = {}
    for name in PACKETS:
        for r in json.loads((ROOT / evidence(name)).read_bytes())['sections']:
            consumers[evidence(name), int(r['va'], 16)] = int(r['consumer'], 16)
    found = []
    for path in index['shards']:
        shard = json.loads((ROOT / path).read_bytes())
        for row in shard.get('data_windows', []):
            key = (row.get('evidence'), row['address'])
            if key not in consumers:
                continue
            want = owners.get(consumers[key])
            have = (row['component'], row.get('dependency'))
            if want is None or want == have or 'staking' not in (want[0], have[0]):
                continue
            found.append((path, row, consumers[key], have, want))
    return found


def shard_for(name, comp, dep):
    suffix = PACKETS[name]
    owner = 'fp-' + comp if dep is None else 'dep-' + dep + '-' + comp
    return 'research/data-windows/%s-%s.json' % (owner, suffix)


def write(found):
    index = json.loads((ROOT / INDEX).read_bytes())
    shards = {}
    def load(p):
        if p not in shards:
            shards[p] = json.loads((ROOT / p).read_bytes())
        return shards[p]
    records = {}
    lines = []
    for path, row, consumer, have, want in found:
        name = row['evidence'].split('/')[2]
        dest = shard_for(name, *want)
        if dest not in index['shards']:
            raise SystemExit('no shard ' + dest)
        src = load(path)
        src['data_windows'] = [r for r in src['data_windows'] if r['id'] != row['id']]
        new = {k: v for k, v in row.items() if k != 'dependency'}
        new['component'] = want[0]
        if want[1] is not None:
            new['dependency'] = want[1]
        d = load(dest)
        d['data_windows'].append(new)
        d['data_windows'].sort(key=lambda r: r['address'])
        rec = records.setdefault(name, json.loads((ROOT / evidence(name)).read_bytes()))
        hits = [r for r in rec['sections'] if int(r['va'], 16) == row['address']]
        assert len(hits) == 1, row['id']
        hits[0]['component'], hits[0]['dependency'] = want
        lines.append('\t'.join([row['id'], hex(consumer), path, dest, '%s/%s' % have, '%s/%s' % want]))
    for p, d in shards.items():
        (ROOT / p).write_text(json.dumps(d, separators=(',', ':')) + '\n')
    for name, rec in records.items():
        b = (json.dumps(rec, indent=1) + '\n').encode()
        (ROOT / evidence(name)).write_bytes(b)
        index['evidence_sha256'][evidence(name)] = sha(b)
        man = ROOT / 'research/work-items' / name / 'MANIFEST.sha256'
        man.write_text(''.join(('%s  records.json\n' % sha(b)) if l.endswith('  records.json\n') else l
                               for l in man.read_text().splitlines(True)))
    (ROOT / INDEX).write_text(json.dumps(index, indent=2) + '\n')
    old = (HERE / 'moves.tsv').read_text().splitlines()[1:] if (HERE / 'moves.tsv').exists() else []
    (HERE / 'moves.tsv').write_text('id\tconsumer\tfrom\tto\twas\tnow\n' + ''.join(l + '\n' for l in sorted(set(old + lines))))


def check():
    index = json.loads((ROOT / INDEX).read_bytes())
    rows = [l.split('\t') for l in (HERE / 'moves.tsv').read_text().splitlines()[1:]]
    owners = code_owner()
    ok = 0
    for rid, consumer, src, dest, was, now in rows:
        shard = json.loads((ROOT / dest).read_bytes())['data_windows']
        hit = [r for r in shard if r['id'] == rid]
        comp, dep = now.split('/')
        dep = None if dep == 'None' else dep
        assert dest in index['shards'] and len(hit) == 1, rid
        assert (hit[0]['component'], hit[0].get('dependency')) == (comp, dep), rid
        assert all(r['id'] != rid for r in json.loads((ROOT / src).read_bytes())['data_windows']), rid
        name = hit[0]['evidence'].split('/')[2]
        rec = [r for r in json.loads((ROOT / hit[0]['evidence']).read_bytes())['sections']
               if int(r['va'], 16) == hit[0]['address']]
        assert len(rec) == 1 and (rec[0]['component'], rec[0]['dependency']) == (comp, dep), rid
        assert owners.get(int(consumer, 16)) == (comp, dep), rid
        ok += 1
    print('moves.tsv rows in place', ok)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    found = scan()
    for path, row, consumer, have, want in found:
        print('mismatch', row['id'], hex(consumer), '%s/%s' % have, '->', '%s/%s' % want)
    print('mismatches with staking on one side', len(found))
    if args.write:
        write(found)
    if (HERE / 'moves.tsv').exists():
        check()


if __name__ == '__main__':
    main()
