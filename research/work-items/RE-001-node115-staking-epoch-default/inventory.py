"""Materialize the seven frozen proposals and distinguish registry and probe coverage."""
from collections import Counter
import csv
import json
import subprocess
import sys

from compare import CALLERS, HERE, LOW, OLD, REV, base, sha


def main():
    t = base.Target()
    packet = json.loads((HERE/'census.json').read_text(encoding="utf-8"))
    data = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    assert sha(data)==packet['coverage_sha256']
    registered = {}
    for w in json.loads(data)['windows']:
        if w['target'] != 'node115':
            continue
        assert w['start'] not in registered
        registered[w['start']] = w
    proposal = {}
    with (OLD/'members.tsv').open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            if r['proposed']!='-':
                proposal[int(r['start'],16)] = r['proposed']
    for folder in ('deployer-pair','agent-map-default','staking-epoch-default'):
        path = HERE if folder=='staking-epoch-default' else OLD.parent/('RE-001-node115-'+folder)
        prefix = json.loads((path/'plan.json').read_text(encoding="utf-8"))['prefix']
        base.HERE = path
        for w in base.verify()['windows']:
            assert w['start'] not in registered
            registered[w['start']] = dict(w,raw_equal=False,relocation_qualified=True,
                                         id=prefix+format(w['start'],'x'))
    names = list(json.loads((OLD.parent/'RE-001-node115-agent-map-default/update.json').read_text(encoding="utf-8"))['proposals'])
    for a,w in registered.items():
        if w['component'] in names and not w.get('dependency'):
            assert proposal.setdefault(a,w['component']) == w['component']
            assert t.fde[a] == w['end'] and (w['raw_equal'] or w['relocation_qualified'])
        else:
            assert a not in proposal
    assert len(proposal)==3564 and all(proposal[a]=='staking' for a in CALLERS)
    assert set(registered) & CALLERS.keys() == {LOW}
    lines = ['component\tstart\tend\tstatus\twindow\tepoch_probe']
    for c in names:
        counts = Counter()
        for a in sorted(x for x in proposal if proposal[x]==c):
            w = registered.get(a)
            status = ('raw' if w['raw_equal'] else 'reloc') if w else 'open'
            counts[status] += 1
            probe = 'reloc' if hex(a) in packet['comparisons'] else '-'
            lines.append('\t'.join([c,hex(a),hex(t.fde[a]),status,w['id'] if w else '-',probe]))
        print(c,sum(counts.values()),dict(counts))
    path = HERE/'inventory.tsv'
    text = '\n'.join(lines)+'\n'
    if '--write' in sys.argv:
        path.write_text(text, encoding="utf-8")
    assert text==path.read_text(encoding="utf-8")


if __name__=='__main__':
    main()
