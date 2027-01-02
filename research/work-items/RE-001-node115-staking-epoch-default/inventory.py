"""Materialize the seven frozen proposals and distinguish registry and probe coverage."""
from collections import Counter
import csv
import json
import subprocess
import sys

from compare import CALLERS, HERE, LOW, OLD, REV, base, sha


def main():
    t = base.Target()
    packet = json.loads((HERE/'census.json').read_text())
    data = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    if not (sha(data)==packet['coverage_sha256']):
        raise AssertionError()
    registered = {}
    for w in json.loads(data)['windows']:
        if w['target'] != 'node115':
            continue
        if not (w['start'] not in registered):
            raise AssertionError()
        registered[w['start']] = w
    proposal = {}
    with (OLD/'members.tsv').open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            if r['proposed']!='-':
                proposal[int(r['start'],16)] = r['proposed']
    for folder in ('deployer-pair','agent-map-default','staking-epoch-default'):
        path = HERE if folder=='staking-epoch-default' else OLD.parent/('RE-001-node115-'+folder)
        prefix = json.loads((path/'plan.json').read_text())['prefix']
        base.HERE = path
        for w in base.verify()['windows']:
            if not (w['start'] not in registered):
                raise AssertionError()
            registered[w['start']] = dict(w,raw_equal=False,relocation_qualified=True,
                                         id=prefix+format(w['start'],'x'))
    names = list(json.loads((OLD.parent/'RE-001-node115-agent-map-default/update.json').read_text())['proposals'])
    for a,w in registered.items():
        if w['component'] in names and not w.get('dependency'):
            if not (proposal.setdefault(a,w['component']) == w['component']):
                raise AssertionError()
            if not (t.fde[a] == w['end'] and (w['raw_equal'] or w['relocation_qualified'])):
                raise AssertionError()
        else:
            if not (a not in proposal):
                raise AssertionError()
    if not (len(proposal)==3564 and all(proposal[a]=='staking' for a in CALLERS)):
        raise AssertionError()
    if not (set(registered) & CALLERS.keys() == {LOW}):
        raise AssertionError()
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
        path.write_text(text)
    if not (text==path.read_text()):
        raise AssertionError()


if __name__=='__main__':
    main()
