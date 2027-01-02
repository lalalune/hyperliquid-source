#!/usr/bin/env python3
"""Apply table.json to research/byte-windows/fp-action-wire.json (run from the repository root).

Withdraws the RE-010 windows with verdict withdrawn and relabels the kept-callee-differs ones with rebuild.window().
Only these windows change; a full rebuild.register() would also re-add windows that other changes removed.
"""
import json
import sys
# Registry: withdraw the 'withdrawn' rows registered from RE-010, relabel the 'kept-callee-differs' ones in place.
sys.path[:0] = ["research/work-items/RE-010-alt-action-serializers", "tools"]
import rebuild as R  # noqa: E402

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



image = R.Image(R.NODE.read_bytes())
stored = json.loads((R.HERE / 'comparison.json').read_text(), object_pairs_hook=_strict_object_pairs_266_0034)['records']
gone, differs = R.callee_identity()
called, again, other = R.action_called(image, stored), R.reused(stored), R.reuse_withdrawn(stored)[1]
index = {r['start']: i for i, r in enumerate(stored)}
sh = "research/byte-windows/fp-action-wire.json"
doc = json.load(open(sh), object_pairs_hook=_strict_object_pairs_266_0034)
mine = lambda w: w['source']['path'].startswith(R.REL + '/')
removed = [w for w in doc['windows'] if mine(w) and w['start'] in gone]
out, relabelled = [], 0
for w in doc['windows']:
    if mine(w) and w['start'] in gone:
        continue
    if mine(w) and w['start'] in differs:
        i = index[w['start']]
        new = R.window(i, stored[i], image, called, again, other, differs)
        assert {k: v for k, v in new.items() if k != 'label'} == {k: v for k, v in w.items() if k != 'label'}, w['id']
        w = new
        relabelled += 1
    out.append(w)
doc['windows'] = out
open(sh, "w").write(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n")
print("removed", len(removed), sum(w['end'] - w['start'] for w in removed), "relabelled", relabelled)
import collections
print(collections.Counter((w['component'], w.get('dependency')) for w in removed))
