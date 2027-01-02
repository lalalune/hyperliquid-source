"""Roll forward only the external reference counts, using the pinned prior graph."""
from pathlib import Path
import csv
import hashlib
import json
import sys

here = Path(__file__).resolve().parent
prior = here.parent/'RE-001-node115-map-drop-owners'
graph = Path(sys.argv[1])
doc = json.loads((here/'census.json').read_bytes())
if not (__debug__ and doc['target_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('node #115',doc['target_sha256'])
digest = hashlib.sha256(graph.read_bytes()).hexdigest()
if not ('edges.jsonl '+digest in (prior.parent/'RE-001-node115-record-drops/inventory.log').read_text()):
    raise AssertionError()
with (prior/'members.tsv').open() as stream:
    members = {int(r['start'],16):r['component'] for r in csv.DictReader(stream,delimiter='\t')}
if not (len(members)==10040):
    raise AssertionError()
targets = {r['start'] for r in doc['records']}
if not (not targets.intersection(members)):
    raise AssertionError()
hit = set()
with graph.open() as stream:
    for item in map(json.loads,stream):
        v = item['start']
        if v in members:
            for pc,k,d,slot in item['outgoing']:
                if d in targets:
                    hit.add(d)
                    print(members[v],hex(v),hex(pc),k,hex(d),hex(slot))
vector = here.parent/'RE-001-node115-large-state-owner'
if not ('external unregistered 982 to 981' in (vector/'inventory.log').read_text()):
    raise AssertionError()
if not (targets.isdisjoint(r['start'] for r in json.loads((vector/'census.json').read_bytes())['records'])):
    raise AssertionError()
print('retained members',len(members),'external unregistered',981,'to',981-len(hit))
if not (not hit):
    raise AssertionError()
seen=set()
for packet in ['perp-meta-copies','map-drop-owners','oracle-receiver','outcome-drops','clearinghouse-vector','locus-drops','large-state-owner','state-misc']:
    census=json.loads((here.parent/('RE-001-node115-'+packet)/'census.json').read_bytes())
    if not (census['target_sha256']==doc['target_sha256']):
        raise AssertionError()
    for r in census['records']:
        if not (r['start'] not in seen and r['start'] not in members):
            raise AssertionError()
        seen.add(r['start'])
if not (len(seen)==25):
    raise AssertionError()
print('disjoint dependency additions',len(seen))
