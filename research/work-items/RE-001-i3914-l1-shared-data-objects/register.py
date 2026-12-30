#!/usr/bin/env python3
"""Data windows over the objects that l1-shared code of node #115 reads and no window covered.

Selection and shards are those of RE-002-node115-data-objects-rerun/register.py (its four rules, unchanged), run on the
captures of recipes.py. Of its result this packet keeps an object only if a first-party l1-shared code window reads it,
directly or through .got, or if a kept object points to it. Objects in LEFT belong to an unlanded packet of issue 11363.

  register.py            select and write records.json, data.bin and results.json
  register.py --shards   also write the data-window shards and pin the evidence
"""
import collections
import importlib.util
import json
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun_register', HERE.parent / 'RE-002-node115-data-objects-rerun/register.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.NAME = HERE, HERE.name
rules.PREFIX, rules.TAIL = 'node115-i3914-dobj-', '-i3914-data-objects.json'
# The list of the earlier run is an LFS file that this script does not need: a pointer slot must then lead to an object that is
# equal in the captures used here or registered, which is stricter.
rules.lzma = types.SimpleNamespace(open=lambda *_: [])
LEFT = {0x5f7341, 0x616a24, 0x916901, 0x92ab3b, 0x938512, 0x93be4a, 0x93c4c4}


def l1_shared_reads(node, rel):
    """Data addresses that first-party l1-shared code windows refer to."""
    cache = rules.scan.load()
    got = node.by['.got']
    wanted = {w['start'] for w in rules.byte_progress.load_registry(rules.ROOT)['windows']
              if w['target'] == 'node115' and w['component'] == 'l1-shared' and not w.get('dependency')}
    out = set()
    for fn, _, target, _, _ in zip(*[iter(cache['refs'])] * 5):
        if cache['funcs'][fn][0] in wanted:
            if got['address'] <= target < got['address'] + got['size'] and rel.get(target) and not rel[target][1]:
                target = rel[target][2]
            out.add(target)
    return out


def main():
    argv, sys.argv = sys.argv, sys.argv[:1]
    rules.main()
    doc, blob = json.loads((HERE / 'records.json').read_text(encoding="utf-8")), (HERE / 'data.bin').read_bytes()
    node = rules.scan.Node()
    reads = l1_shared_reads(node, node.relocations())
    rows, keep, size = [r for r in doc['records'] if r['address'] not in LEFT], set(), -1
    while size != len(keep):
        size = len(keep)
        for r in rows:
            if any(r['address'] <= a < r['address'] + r['size'] for a in reads):
                keep.add(r['address'])
                reads |= {x['addend'] for x in r['relocations']}
    records, data = [], bytearray()
    for r in rows:
        if r['address'] in keep:
            records.append({**r, 'offset': len(data)})
            data += blob[r['offset']:r['offset'] + r['size']]
    (HERE / 'data.bin').write_bytes(bytes(data))
    doc = {'target_sha256': doc['target_sha256'], 'data_sha256': rules.sha(data), 'records': records}
    (HERE / 'records.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    kinds, owners, builds = collections.Counter(), collections.Counter(), collections.Counter()
    for r in records:
        for table, key in ((kinds, f"{r['section']} {r['kind']}"),
                           (owners, r['component'] + ('/' + r['dependency'] if r['dependency'] else '')), (builds, r['build'])):
            table[key + ' objects'] += 1
            table[key + ' bytes'] += r['size']
    results = {'target_sha256': doc['target_sha256'], 'records': len(records), 'bytes': len(data),
               'pointer_slots': sum(len(r['relocations']) for r in records),
               'kinds': dict(sorted(kinds.items())), 'owners': dict(sorted(owners.items())), 'builds': dict(sorted(builds.items()))}
    (HERE / 'results.json').write_text(json.dumps(results, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(results, indent=1))
    if '--shards' in argv:
        rules.shards(records, bytes(data))


if __name__ == '__main__':
    main()
