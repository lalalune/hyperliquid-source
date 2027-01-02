"""RE-001 #3929. Join the bounded comparisons to the frozen eight-way review. MIT."""
import csv
from collections import Counter
from pathlib import Path
import sys

from compare_values import (HERE, SHA, TARGET, sha, Image, read, load_fdes, LINKS, TREE, DEQUE,
                            VECTOR, SLOTS, FIRST, SECOND, OTHER, THIRD, TAIL, REST, LAST,
                            POP, READ, CLOSE, STOP, ITER, VEC1, VEC2, json)


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


review = HERE.parent/"RE-001-node115-consensus-read-drop/review.tsv"
assert __debug__ and sha(review.read_bytes()) == "746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"
prior = json.loads((HERE/"records.json").read_bytes())
img = Image(TARGET.read_bytes())
assert sha(img.data) == SHA == prior["target"]
ends = dict(load_fdes(img.data))
with review.open() as f:
    rows = {int(r["start"],16):r for r in csv.DictReader(f,delimiter="\t")}
assert len(rows)==10318
held = {SECOND:TREE, TAIL:TREE, OTHER:DEQUE, REST:DEQUE, THIRD:VECTOR, LAST:VECTOR}
assert rows.keys() & LINKS.keys() == held.keys()
new = {TREE,DEQUE,VECTOR,SLOTS[FIRST]}
report = ["start\tend\trole\tprior_review\tstatus\tbytes\traw\tfixed\tcaller_or_slot"]
for a in sorted(LINKS):
    r = prior["windows"][hex(a)]
    assert r["start"]==a and r["end"]==ends[a]
    assert read(img,a,ends[a]-a).hex()==r["target"]
    assert r["raw"] < len(bytes.fromhex(r["target"])) and a in r["bound"]
    if a in held:
        assert rows[a]["component"]=="consensus" and rows[a]["status"]=="reloc"
        assert {s[0] for s in prior["sites"][str(a)]}=={held[a]}
    if a in (CLOSE,STOP,POP,READ):
        role = "tokio"
    elif a in SLOTS.values() or a==ITER:
        role = "rust-alloc"
    else:
        role = "drop-glue"
    via = {s[0] for s in prior["sites"].get(str(a),[])}
    via.update(s for s,v in SLOTS.items() if v==a)
    via.update(p for p,links in LINKS.items() if a in links)
    assert via
    label = "hold-consensus" if a in held else "outside"
    report.append("\t".join(map(str,[hex(a),hex(ends[a]),role,label,"reloc",ends[a]-a,
                                   r["raw"],r["fixed"],",".join(map(hex,sorted(via))) or "-"])))
print("node 115",SHA)
for label, group in (("new probes",new),("held",held),("other controls",set(LINKS)-new-held.keys())):
    print(label,len(group),sum(ends[a]-a for a in group),
          *[sum(prior["windows"][hex(a)][k] for a in group) for k in ("raw","fixed")])
for component in sorted({r["component"] for r in rows.values()}):
    group = [a for a,r in rows.items() if r["component"]==component and a not in held]
    assert _strict_all(ends[a]==int(rows[a]["end"],16) for a in group)
    print(component,len(group),sum(ends[a]-a for a in group),
          sorted(Counter(rows[a]["status"] for a in group).items()))
text = "\n".join(report)+"\n"
if sys.argv[1:]==["--write"]:
    (HERE/"members.tsv").write_text(text)
else:
    assert text==(HERE/"members.tsv").read_text()
