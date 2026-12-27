#!/usr/bin/env python3
"""Data windows over the objects that the functions of the evm-rpc list of node #115 read and no window covered.

Selection is RE-002-node115-data-objects-rerun/register.py (its four rules, unchanged), run on the captures of capture.py. Of its result this
packet keeps an object only if a function that inventory.tsv of RE-011-node115-evm-rpc-binary-inventory owns reads it, directly or through .got,
or if a kept object points to it.

  register.py            select and write records.json, data.bin and results.json
  register.py --shards   also write the data-window shards; the index entry is made when they are landed
"""
import collections
import csv
import importlib.util
import json
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('rerun_register', HERE.parent / 'RE-002-node115-data-objects-rerun/register.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.NAME = HERE, HERE.name
rules.PREFIX, rules.TAIL = 'node115-evmrpc-list-data-', '-evm-rpc-list-data-1226.json'
# As in RE-001-i3914-l1-shared-data-objects: without the equal ranges of the earlier run a pointer slot must lead to an object that is equal here
# or registered, which is stricter.
rules.lzma = types.SimpleNamespace(open=lambda *_: [])
LIST = HERE.parent / 'RE-011-node115-evm-rpc-binary-inventory/inventory.tsv'


def owned():
    with LIST.open(encoding='utf-8') as f:
        return {int(r['start'], 16) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if r['decision'] in ('evm-rpc', 'undecided')}


def reads(node, rel, wanted):
    """Data addresses that the wanted functions refer to."""
    cache, got, out = rules.scan.load(), node.by['.got'], set()
    if len(cache['refs']) % 5:
        raise ValueError('refs census is not a whole number of 5-field rows: %d' % len(cache['refs']))
    for fn, _, target, _, _ in zip(*[iter(cache['refs'])] * 5):
        if cache['funcs'][fn][0] in wanted:
            if got['address'] <= target < got['address'] + got['size'] and rel.get(target) and not rel[target][1]:
                target = rel[target][2]
            out.add(target)
    return out


def shards(records):
    """One shard per owner. The rows are those of the rerun packet; its index edit is left to the landing."""
    index = rules.ROOT / 'research/data-windows.json'
    real, text = Path.write_text, index.read_text()

    def write(path, data, *args, **kwargs):
        return len(text) if path == index else real(path, data, *args, **kwargs)
    Path.write_text = write
    try:
        rules.shards(records, b'')
    finally:
        Path.write_text = real


def main():
    argv, sys.argv = sys.argv, sys.argv[:1]
    rules.main()
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes()
    node = rules.scan.Node()
    wanted, keep, size = reads(node, node.relocations(), owned()), set(), -1
    while size != len(keep):
        size = len(keep)
        for r in doc['records']:
            if any(r['address'] <= a < r['address'] + r['size'] for a in wanted):
                keep.add(r['address'])
                wanted |= {x['addend'] for x in r['relocations']}
    records, data = [], bytearray()
    for r in doc['records']:
        if r['address'] in keep:
            records.append({**r, 'offset': len(data)})
            data += blob[r['offset']:r['offset'] + r['size']]
    (HERE / 'data.bin').write_bytes(bytes(data))
    doc = {'target_sha256': doc['target_sha256'], 'data_sha256': rules.sha(data), 'records': records}
    (HERE / 'records.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    kinds, owners, builds = collections.Counter(), collections.Counter(), collections.Counter()
    for r in records:
        for table, key in ((kinds, f"{r['section']} {r['kind']}"),
                           (owners, r['component'] + ('/' + r['dependency'] if r['dependency'] else '')), (builds, r['build'])):
            table[key + ' objects'] += 1
            table[key + ' bytes'] += r['size']
    results = {'target_sha256': doc['target_sha256'], 'records': len(records), 'bytes': len(data),
               'pointer_slots': sum(len(r['relocations']) for r in records),
               'kinds': dict(sorted(kinds.items())), 'owners': dict(sorted(owners.items())), 'builds': dict(sorted(builds.items()))}
    (HERE / 'results.json').write_text(json.dumps(results, indent=1) + '\n')
    print(json.dumps(results, indent=1))
    if '--shards' in argv:
        shards(records)


if __name__ == '__main__':
    main()
