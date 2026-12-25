"""owners.py: the registered functions of #115 that name each object of records.json -> owners.json and referents.tsv

An object goes to the component whose functions name it most often; assets keeps ties. Functions under foundation (library code) decide only if nobody else
names the object. A function that the inventory of assets owns by evidence counts as assets, also where its window has another label. The references come from the scan of RE-001-node115-assets-binary-inventory. New code, MIT.
"""
import bisect, collections, json, sys
from pathlib import Path

H = Path(__file__).resolve().parent
sys.path.insert(0, str(H.parent / 'RE-001-node115-assets-binary-inventory'))
import features, inventory, windows  # noqa: E402


def choose(votes):
    """The component with the most naming functions; assets keeps only ties it takes part in."""
    best = max(votes.values(), default=0)
    top = [k for k in sorted(votes) if votes[k] == best]
    return 'assets' if not top or 'assets' in top else top[0]


def main():
    b, reg = features.Binary(), windows.Registry()
    ours = {int(r['start'], 16) for r in inventory.read('inventory.tsv') if inventory.counted(r)}
    recs = sorted(json.loads((H / 'records.json').read_text())['records'], key=lambda r: r['va'])
    at, named = [r['va'] for r in recs], collections.defaultdict(dict)
    for a in b.starts:
        for ref in b.row[a].refs:
            i = bisect.bisect_right(at, ref[2]) - 1
            if i >= 0 and ref[2] < at[i] + recs[i]['size']:
                named[at[i]][a] = 'assets' if a in ours else reg.owner(a) or 'none'
    owners, rows = {}, []
    for r in recs:
        c = collections.Counter(x for x in named[r['va']].values() if x != 'none')
        first = collections.Counter({k.split('/')[0]: 0 for k in c})
        for k, n in c.items():
            first[k.split('/')[0]] += n
        votes = {k: n for k, n in first.items() if k != 'foundation'} or dict(first)
        who = choose(votes)
        if who != 'assets':
            owners[hex(r['va'])] = {'component': who}
        rows.append(f"{r['va']:#x}\t{r['size']}\t{r['kind']}\t{who}\t" + ' '.join(f'{k}:{v}' for k, v in sorted(collections.Counter(named[r['va']].values()).items())))
    (H / 'owners.json').write_text(json.dumps(owners, indent=1) + '\n')
    (H / 'referents.tsv').write_text('address\tsize\tkind\tcomponent\tnaming functions by owner\n' + '\n'.join(rows) + '\n')
    print(len(rows), 'objects,', len(owners), 'for another component:', collections.Counter(o['component'] for o in owners.values()))


main()
