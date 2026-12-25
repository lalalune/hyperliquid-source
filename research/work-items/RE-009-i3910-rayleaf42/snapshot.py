"""Check historical provenance separately from placement. No live catalogue dependency."""
import csv
from collections import defaultdict
import json
import subprocess
from common import CONFIG, HERE, Path, require

BASE = '6c8e49ef0dc774a5656a14251c907e4bd627f446'


def entries(path):
    with path.open() as stream:
        return list(csv.DictReader(stream, delimiter='\t'))


def receivers():
    incoming = defaultdict(set)
    for name, keys in [('slots',('visit','constructor')),('nested',('visit','create'))]:
        rows = entries(Path('research/work-items/RE-009-i3910-rayon41')/(name+'.tsv'))
        chosen = []
        for row in rows:
            relevant = [k for k in keys if row[k] in CONFIG]
            if relevant:
                chosen.append({k: v for k,v in row.items() if k!='terminal'
                               and not k.startswith(('local','injected'))})
                for key in relevant:
                    incoming[row[key]].add(name+'-'+key)
        require(chosen == entries(HERE/(name+'.tsv')), name)
    require({k:sorted(v) for k,v in incoming.items()} == {k:v['roles'] for k,v in CONFIG.items()},
            'projected roles')


def history():
    old = json.loads((HERE/'previous.json').read_bytes())
    actual = {}
    for shard in sorted({v['shard'] for v in old.values()}):
        data = subprocess.check_output(['git','show',BASE+':'+shard])
        for row in json.loads(data)['windows']:
            key = hex(row['start'])
            if key in old:
                require(key not in actual, 'duplicate historical start')
                actual[key] = dict(shard=shard,row=row)
    require(actual == old, 'historical ownership, metadata or source differs')
    print('PASS historical ABCI rows',BASE,len(old))


if __name__ == '__main__':
    receivers()
    print('PASS receiver projections', len(CONFIG))
    history()
