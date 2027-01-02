#!/usr/bin/env python3
"""Offline replay of focused census facts, current ownership and rejection controls."""
import copy
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents

spec = importlib.util.spec_from_file_location('fork_replay', ROOT / 'tests/test_fork_reader_replay_115.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(node).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
registry = load_registry(ROOT)
frames = fde_extents(node)
rows = list(csv.DictReader((m.PACKET / 'comparisons.tsv').open(), delimiter='\t'))
census = json.loads((ROOT / 'research/work-items/RE-010-alt-trading-state-json-trackers-and-value/census.json').read_bytes())
shard = json.loads((ROOT / 'research/byte-windows/alt-trading-state-json-w2.json').read_bytes())
registered = {w['start'] for w in shard['windows']}
missing = [w for w in census['windows'] if w['start'] not in registered]
if not (missing == json.loads((HERE / 'focused-census-records.json').read_text())):
    raise AssertionError()
if not (len(missing) == 25):
    raise AssertionError()
if not (sum(w['end']-w['start'] for w in missing) == 14802):
    raise AssertionError()


def run(label, candidate, expect_success, altered_path=None, altered_bytes=None):
    stream = io.StringIO()
    original_read = Path.read_bytes
    def read(path):
        if altered_path is not None and path == altered_path:
            return altered_bytes
        return original_read(path)
    with patch.object(m, 'load_registry', return_value=candidate), \
         patch.object(m, 'fde_extents', return_value=frames), \
         patch.object(Path, 'read_bytes', read):
        suite = unittest.TestSuite([m.ForkReaderReplay('test_compiler_sources_and_shared_owners')])
        result = unittest.TextTestRunner(stream=stream).run(suite)
    if not (result.wasSuccessful() == expect_success):
        raise AssertionError(label + '\n' + stream.getvalue())
    print(json.dumps({'control': label, 'accepted': result.wasSuccessful(),
                      'failures': len(result.failures), 'errors': len(result.errors)}), flush=True)

run('all 234 original candidates and current owners', registry, True)
a = missing[0]['start']
idx = next(i for i,w in enumerate(registry['windows']) if w['start'] == a)
for label, change in [
    ('missing current owner', lambda r: r['windows'].pop(idx)),
    ('overlapping current owner', lambda r: r['windows'].append(dict(r['windows'][idx], id='negative-overlap', start=a+1))),
    ('wrong current target', lambda r: r['windows'][idx].update(target='negative-target')),
    ('wrong target body digest', lambda r: r['windows'][idx].update(target_body_sha256='0'*64)),
    ('wrong compiler offset', lambda r: r['windows'][idx]['source'].update(offset=r['windows'][idx]['source']['offset']+1)),
    ('lost historical owner identity', lambda r: r['windows'][idx].update(id='negative-owner')),
]:
    candidate = dict(registry, windows=list(registry['windows']))
    candidate['windows'][idx] = copy.deepcopy(candidate['windows'][idx])
    change(candidate)
    run(label, candidate, False)
census_path = ROOT / 'research/work-items/RE-010-alt-trading-state-json-trackers-and-value/census.json'
bad = copy.deepcopy(census)
bad['windows'][0]['relocations'][0]['offset'] += 1
run('changed original relocation record', registry, False, census_path, json.dumps(bad).encode())
run('changed target identity', registry, False, ROOT / 'artifacts/node/115/hl-node', bytes([node[0]^1])+node[1:])
print('PASS: static-only; 234 per-function opcode controls also enforced; no gate claimed.', flush=True)
