"""A second quantity check. Do the roots select the same pair if all 101 B text is absent?"""
import argparse
import json
from pathlib import Path
from forecast import (Blind, TOP, OTHER, HERE, TARGET, constructor_pair, dump, models,
                      need, one, sha, stripped, u)


def follow(b, node, order):
    path = []
    for i in order:
        tables = b.descs(node)
        t = tables[i]
        site = one([x for x, op, p in b.methods(node) if op == "lea" and p == t],
                   "unique table in parent")
        path.append(dict(node=node, length=b.size(node), order=i, site=site,
                         table=t, fields=b.desc[t], layouts=[b.desc[p][:2] for p in tables]))
        node = b.desc[t][2]
    return path


def inline(b, visit):
    # Two GOT leaf methods and two direct calls in this unmeasured specialization.
    q = [b.disp(visit, i) for i in (61, 91, 121, 150)]
    need(b.size(visit) == 164 and [b.relative[p] for p in q[:2]] == [0x14196d0, 0x14199b0]
         and b.relative[b.tail(q[2])] == 0x141a020 and b.size(q[3]) == 12, "inline roles")
    return dict(visit=visit, calls=q, init=b.tail(q[2]), status=b.body(q[3]).hex())


def find(fill):
    objs = models()
    # Sizes come from the target FDE directory. Blind erases these bodies before any scan.
    others = {a: {"frame": {"range": 101}} for a, f in u.load_target().fdes.items()
              if f["end"] == a+101}
    need(len(others) == 256 and not set(others) & set(objs), "exclusion set")
    b = Blind(fill, {**objs, **others})
    m = json.loads((HERE/"layouts.json").read_bytes())
    opt = objs[0x22a11e0]["model"]
    left, right = [follow(b, r, [21])[-1] for r in (TOP, OTHER)]
    need(left["fields"][2] == 0x22a11e0 and left["layouts"] == right["layouts"], "slot 26")
    peer = right["fields"][2]
    need(b.same_at(peer, opt), "inline mirror")
    make, direct = [b.target(peer, f) for f in opt["fields"][:2]]
    # Independent search for an 8/8 object sharing the option mirror's constructor.
    parents = []
    for a in b.same(m["13"]):
        ps = b.descs(a)
        layouts = [b.desc[p][:2] for p in ps]
        need(layouts == [tuple(f["vtable"][1:]) for f in m["13"]["fields"][:-1]],
             "model 13 receiver roles")
        parents.append(dict(parent=a, tables=ps, bindings=[b.desc[p] for p in ps],
                            describes=[p for p in ps if b.desc[p][3] == make]))
    receiver = one([p for r in parents for p in r["describes"]], "mirror receiver")
    # Same descriptor load index at each successive level. Check every sibling geometry.
    local, mirror = [follow(b, root, [15, 1, 1, 1, 5]) for root in (TOP, OTHER)]
    need([e["layouts"] for e in local] == [e["layouts"] for e in mirror], "paired roots")
    need([e["length"] for e in local[1:]] == [e["length"] for e in mirror[1:]],
         "paired parent FDEs")
    need(mirror[-1]["table"] == receiver and local[-1]["node"] in [r["parent"] for r in parents],
         "root to model 13")
    size, align, mv, mc = mirror[-1]["fields"]
    size2, align2, first, ctor = local[-1]["fields"]
    need((size, align, size2, align2) == (8, 8, 8, 8) and mc == make and mv != direct,
         "direct vs table variants")
    constructor_pair(b, ctor, make)
    # 48 B allocation, two 24 B empty slots, capacity and length 2.
    code = b.body(ctor)
    for op in ["bf30000000", "48890848894818", "48c70302000000", "48c7431002000000"]:
        need(bytes.fromhex(op) in code, "two initialization slots")
    need(b.starts[b.starts.index(make):b.starts.index(make)+3] == [make, direct, mv],
         "mirror triple")
    leaves = [inline(b, x) for x in (direct, mv)]
    k = [{"offset": j} for j in (61, 91, 121, 150)]
    need(stripped(b.body(mv), k) == stripped(b.body(direct), k)
         and leaves[0]["init"] == leaves[1]["init"]
         and leaves[0]["calls"][-1] == leaves[1]["calls"][-1]
         and leaves[0]["calls"][2] != leaves[1]["calls"][2], "separate but equivalent unit leaves")
    # Retain the entire candidate set, including other 8/8 paired descriptors.
    candidates = []
    for n, later in enumerate(b.starts):
        if n < 2 or later not in others:
            continue
        c, v = b.starts[n-2:n]
        if v not in others or b.size(c) != 77 or c in b.excluded:
            continue
        if not b.body(c).startswith(bytes.fromhex("534889fbbf30000000")):
            continue
        ds = [[p, t[0], t[1]] for p, t in b.desc.items() if t[2:] == (v, c)]
        candidates.append(dict(make=c, first=v, second=later, descriptor=sorted(ds),
                               relative=b.indata[later], callers=b.incoming[later]))
    empty = one([x for x in candidates if x["descriptor"] and not x["relative"]
                 and not x["callers"]], "unreferenced second visitor")
    need(empty["make"] == ctor and empty["first"] == first and
         empty["descriptor"] == [[local[-1]["table"], size2, align2]], "pair agreement")
    selected = [ctor, empty["second"]]
    units = []
    for p, t in sorted(b.desc.items()):
        if t[:2] != (0, 1) or b.desc.get(p+40) != t or b.holes([p, p+40]) != [p, p+40]:
            continue
        units.append(dict(tables=[p, p+40], methods=t[2:], status=b.body(t[2]).hex(),
                          init=b.tail(t[3])))
    need(len(units) == 3 and all(x["status"] == leaves[0]["status"] and
                                  x["init"] == leaves[0]["init"] for x in units), "unit alternatives")
    group = m["6"]
    need((group["size"], group["align"]) == (8, 8) and len(bytes.fromhex(group["body"])) == 101
         and [f["vtable"][1:] for f in group["fields"][:-1]] == [[8, 8], [0, 1]],
         "compatible grouped geometry")
    return dump(dict(target=TARGET, withheld_extra=sorted(others), option=[left, right],
                     mirror_pair=[make, direct], mirror_variants=leaves, parent_candidates=parents,
                     path=[local, mirror], constructor=code.hex(), candidates=candidates,
                     geometry=group, unit_alternatives=units, selected=selected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    out = find(0)
    need(out == find(0xcc), "exclusion fill changed prediction")
    if args.export:
        (args.export/"quantity.json").write_bytes(out)
    else:
        need(out == (HERE/"quantity.json").read_bytes(), "quantity.json")
    d = json.loads(out)
    print("15 subjects plus 256 x 101-byte FDEs erased twice, matching predictions")
    print(len(d["parent_candidates"]), "parents,", len(d["candidates"]), "triples,",
          len(d["unit_alternatives"]), "indistinguishable unit pairs")
    print("quantity pair", *(hex(a) for a in d["selected"]))
    print("quantity.json", sha(out))

