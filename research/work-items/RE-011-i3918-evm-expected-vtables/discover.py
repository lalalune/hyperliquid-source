"""Recompute nodes.tsv (first two columns): every RE-001-decoded vtable with a null drop word, size 0, align 1 and one
method whose method is a registered evm window labelled as a Visitor::expecting body. Prints the count and whether the
list equals nodes.tsv. Depends on the live registry: a later owner move of a slot window changes the result."""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
import byte_progress  # noqa: E402
import decode  # noqa: E402
from features import Features  # noqa: E402

F = Features(decode.Image(), decode.load())
W = {}
for w in byte_progress.load_registry(ROOT)["windows"]:
    if w.get("target") == "node115":
        W.setdefault(w["start"], w)
found = []
for p, drop, size, align, methods in F.vtables:
    if len(methods) != 1 or drop or size != 0 or align != 1:
        continue
    w = W.get(methods[0])
    if w and w["component"] == "evm" and "expecting" in w["label"]:
        found.append((p, methods[0]))
found.sort()
frozen = [tuple(int(x, 16) for x in l.split("\t")[:2]) for l in (HERE / "nodes.tsv").read_text().splitlines()[1:]]
print("single-method expecting vtables with an evm slot window", len(found), "slots", len({f for _, f in found}))
print("equal to nodes.tsv", found == frozen)
DW = json.loads((ROOT / 'research/data-windows.json').read_text())
OTHER = {}
for s in DW['shards']:
    if s.endswith('fp-evm-expected-vtables.json'):
        continue
    for w in json.loads((ROOT / s).read_text()).get('data_windows', []):
        if w.get('target', 'node115') == 'node115':
            OTHER.setdefault(w['address'], w['id'])
for w in DW['data_windows']:
    if w.get('target', 'node115') == 'node115':
        OTHER.setdefault(w['address'], w['id'])
col3 = [l.split(chr(9))[2] if len(l.split(chr(9))) > 2 else '' for l in (HERE / 'nodes.tsv').read_text().splitlines()[1:]]
want = [OTHER.get(p, '') for p, _ in found]
print('vtables with a data window from another packet', sum(1 for x in want if x))
print('nodes.tsv column 3 equal to the registry', col3 == want)
if '--write' in sys.argv and found == frozen:
    lines = (HERE / 'nodes.tsv').read_text().splitlines()
    out = [lines[0]] + [chr(9).join(l.split(chr(9))[:2] + [x] + l.split(chr(9))[3:]) for l, x in zip(lines[1:], want)]
    (HERE / 'nodes.tsv').write_text(chr(10).join(out) + chr(10))
