"""callers.py [START...]: for each start in select.json (or each given start), list the direct call/jmp rel32 sites in node 115 .text and the owner-table
row (RE-001-node115-function-owners/owners.tsv.gz) of the function holding each site, and the label of the registered window that holds it. Static read only."""
import bisect, gzip, json, re, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from byte_progress import load_registry

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
text = next(s for s in sections(data) if s["name"] == ".text")
b = data[text["offset"]:text["offset"] + text["size"]]; va0 = text["address"]
rows = [l.rstrip("\n").split("\t") for l in gzip.open(ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt")][1:]
starts = [int(r[0], 16) for r in rows]
reg = sorted((w["start"], w["end"], w["label"]) for w in load_registry(ROOT)["windows"] if w["target"] == "node115")
rs = [x[0] for x in reg]
def label(a):
    i = bisect.bisect_right(rs, a) - 1
    return reg[i][2][:150] if i >= 0 and reg[i][0] <= a < reg[i][1] else "(no window)"
def owner(a):
    r = rows[bisect.bisect_right(starts, a) - 1]
    return "%s..%s %s %s" % (r[0], r[1], r[5], r[6])
want = sorted(int(k, 16) for k in (sys.argv[1:] or json.load(open(HERE / "select.json"), object_pairs_hook=_strict_object_pairs_264_2334)))
sites = {a: [] for a in want}
for m in re.finditer(rb"[\xe8\xe9]", b):
    i = m.start()
    if i + 5 > len(b): break
    d = va0 + i + 5 + struct.unpack_from("<i", b, i + 1)[0]
    if d in sites: sites[d].append(va0 + i)
for a in want:
    print("%#x self: %s; %d direct sites" % (a, owner(a), len(sites[a])))
    for s in sites[a]: print("   %#x in %s | %s" % (s, owner(s), label(s)))
