"""Infer role assignments with all 41 receiver FDEs unavailable."""
import argparse
import struct
from capture import HERE, TARGET, dump, frame, require, sha
from view import Outside, one


def run(v, a, score):
    candidates = v.consecutive(a)
    require(len(candidates) > 0, "missing descriptor series")
    ranked = [(score(p), p) for p in candidates]
    best = max(t for t, _ in ranked)
    base = one((p for t, p in ranked if t == best), "strongest consecutive descriptor series")
    return [base+40*i for i in range(len(v.widths(a)))], [[hex(p), t] for t, p in ranked]


def ext(v, user):
    """All verified descriptor loads of an exterior function, in instruction order."""
    require(user not in v.roots, "exterior witness required")
    code = v.code(user)
    hits = {pc: p for p, xs in v.refs.items() for a, pc in xs if a == user}
    decoded = set()
    for i in v.md.disasm(code, user):
        k = i.address-user
        if k in hits:
            decoded.add(k)
            require(i.mnemonic == "lea" and i.size == 7 and i.address+7+i.disp == hits[k],
                    "disjoint load")
    require(bool(hits) and decoded == hits.keys(), "exterior loads")
    return [p for k, p in sorted(hits.items())]


def overlap(v, a, j):
    caller = {v.desc[p][2] for p in v.parents[a]}
    helpers = {c for d in caller for c in v.near(d)}
    candidates = []
    for p in v.possible(a, j):
        drop = v.desc[p][2]
        if not drop:
            continue
        h = sorted(set(v.near(drop)) & helpers)
        if h:
            candidates.append((p, h))
    return candidates


def maps(v, a):
    # Last field of these receivers is a map. Parent and standalone drop
    # glue have the same nontrivial function calls even across object files.
    candidates = overlap(v, a, 2)
    d, support = one(candidates, "shared map cleanup")
    before = [p for p in v.possible(a, 0) if p < d and v.desc[p][3] == 0x141b610]
    first = max(before)
    if v.roots[a][1] == 9:
        mid = one((p for p in v.possible(a, 1, True) if first < p < d), "marker after bytes")
    elif first in v.refs:
        other = ext(v, 0x3ef3a20)
        require(other[0] == first and len(other) == 3, "same model sibling prefix")
        mid = other[1]
    else:
        mid = first + 40
    require(d-first <= 0x180, "map cluster")
    return [first, mid, d], dict(rule="parent and map drop calls, shared prefix",
                                 shared_calls=list(map(hex, support)),
                                 preceding_bytes=list(map(hex, before)))


def twins(v, a):
    # Both exterior siblings have the same primitive field before a common
    # map, then the same second primitive, then distinct 34-byte children.
    witness = [ext(v, k) for k in (0x5ad0690, 0x5ad07c0)]
    require([len(x) for x in witness] == [6, 6] and witness[0][2:5] == witness[1][2:5],
            "six-field twin reuse")
    for parts in witness:
        require([v.desc[p][:2] for p in parts] == v.widths(a), "sibling layout")
    parent, shared = one(overlap(v, a, 0), "nested 72-byte map wrapper")
    parents = sorted(one(v.parents[t], "map parent") for t in (0x2b93310, 0x2b933a0))
    require(parent in parents and parents[1]-parents[0] == 5*40, "paired descriptor series")
    first = parents[0]
    third = one((p for p in v.possible(a, 2, True)
                 if v.desc[p][3] == v.desc[witness[0][2]][3]), "unreferenced primitive")
    row = [parent, parent+40, third, first+80, first+120, parent+(160 if parent == first else 80)]
    require(v.desc[row[4]][3] == v.desc[witness[0][4]][3] and all(p not in v.refs for p in row),
            "twin method or exterior reference")
    return row, dict(rule="paired map wrappers, repeated primitive and shared map roles",
                     parent_calls=list(map(hex, shared)), ext=[[hex(p) for p in r] for r in witness])


def choice(v, a):
    n = len(v.widths(a))
    index = v.roots[a][1]
    if index in (9, 12):
        return maps(v, a)
    if index == 11:
        return twins(v, a)
    if index in (1, 2, 14, 24, 33, 56, 94, 107, 137, 140, 10):
        values, ranks = run(v, a, lambda p: sum(p+40*j not in v.refs for j in range(n)))
        return values, dict(rule="ordered full-width series, most unreferenced", scores=ranks)
    if index == 45:
        series, ranks = run(v, a, lambda p: sum(p+40*j not in v.refs for j in range(n)) -
                           2*int(any(v.desc.get(s, ())[:2] == (72, 8) and s not in v.refs
                                     for s in [p-40, p+80])))
        return series, dict(rule="independent pair, exclude longer all-72 series", scores=ranks)
    if index == 23:
        def support(p):
            drop_calls = {c for r in v.parents[a] for c in v.near(v.desc[r][2])}
            return sum(len(drop_calls & set(v.near(v.desc[k][2]))) for k in [p, p+40]
                       if k not in v.refs)
        values, ranks = run(v, a, support)
        require(support(values[0]) > 0, "unsupported pair")
        return values, dict(rule="consecutive pair with parent drop calls", scores=ranks)
    if index == 22:
        common = ext(v, 0x35c3f90)[1]
        start = ext(v, 0x35c40d0)[1]+40
        return [start, start+40, common, start+80], dict(
            rule="after exterior 16-byte row, reuse one-byte scalar", seeds=["0x35c3f90", "0x35c40d0"])
    if index == 18:
        return [ext(v, 0x35c2d50)[1]], dict(rule="local repeated primitive", seed="0x35c2d50")
    if index == 35:
        data, shared = one(overlap(v, a, 0), "32-byte field drop")
        return [data, ext(v, 0x364cba0)[0]], dict(rule="map drop and common 12-byte field",
                                                  shared_calls=list(map(hex, shared)))
    # A single exterior prediction per remaining role. These are weaker.
    # No alternate is tried if the frozen prediction misses.
    return sparse(v, a)


def sparse(v, a):
    index = v.roots[a][1]
    why = dict(rule="partial exterior evidence", tentative=True)
    selected = [None]*len(v.widths(a))

    def witness(code, slot):
        why.setdefault("exterior", []).append([hex(code), slot])
        return ext(v, code)[slot]

    if index == 91:
        # Boolean repetitions in the adjacent visitors and a map between
        # the last 8-byte scalar and the next independent field visitor.
        p = witness(0x3d26c30, -1)
        selected = [p, witness(0x3d26c30, 2), witness(0x3d27930, 1), p+40]
        require(p+40 not in v.refs, "isolated map")
    if index == 97:
        p = witness(0x3d25f00, 9)
        selected = [p, p+40, p+80, witness(0x3d27930, 1), witness(0x3d27930, 0)]
        require(p+40 not in v.refs and p+80 not in v.refs, "two map gap")
    if index == 103:
        selected = [witness(0x3d27930, 0), witness(0x3d27930, 1),
                    witness(0x3d26c30, 2), witness(0x3d27a10, 1)]
    if index == 116:
        p = witness(0x3d2ded0, 2)
        selected = [witness(0x3d2afa0, 3), p+40]
        require(p+40 not in v.refs, "unique 200-byte role")
    if index == 26:
        selected = [witness(0x3d27a10, 1), witness(0x3d2afa0, 0)]
    if index == 121:
        selected = [witness(0x3d27930, 1), witness(0x3d26c30, -1),
                    witness(0x3d26c30, 7), witness(0x3d26c30, 2)]
    if index == 138:
        p = witness(0x43086b0, 2)
        selected = [p-80, p-40, p, witness(0x43086b0, 3), witness(0x43086b0, 4)]
        require(p-80 not in v.refs and p-40 not in v.refs, "40 and 24 byte gap")
    if index == 139:
        p = witness(0x430a090, 0)
        selected = [p+40, witness(0x430a000, 0), p+80, p+120]
    if index == 6:
        # Two equal-looking zero-sized tag visitors. The two exterior
        # pairings are evidence of a family, not unique role assignment.
        sibling = 0x37140a0 if a == 0x43c6a50 else 0x46f5500
        selected = [witness(sibling, 0), witness(sibling, 1)]
    if index == 165:
        q = witness(0x44e7090, -1)
        selected = [witness(0x44e7090, -3), witness(0x44e7090, -4), q+40]
    if index == 177:
        p = witness(0x44f3140, 0)
        selected = [p-80, p-40, witness(0x44f3140, 1), witness(0x44e7090, -3)]
    if index == 87:
        # Independent wire layout suggests bucket/price/optional/asset/
        # ratio/price. Each scalar choice is provisional across type aliases.
        selected = [witness(0x3d25f00, 3), witness(0x3d25f00, 6), witness(0x3d25f00, 2),
                    witness(0x3d26c30, -1), witness(0x3d25f00, -1)]
        why["limit"] = "multiple 8 and 16 byte scalars, no exclusive series"
    return selected, why


def place(a, model, targets):
    buf = bytearray.fromhex(model["body"])
    require(len(model["fields"]) == len(targets), "section assignments")
    for row, addr in zip(model["fields"], targets, strict=True):
        at = row["offset"]
        require(row["addend"] == -4 and row["kind"] in (2, 4) and
                buf[at:at+4] == bytes(4), "field insertion")
        if addr is not None:
            struct.pack_into("<i", buf, at, addr+row["addend"]-a-at)
    return bytes(buf)


def forecast(fill):
    v = Outside(fill)
    rows, details = [], {}
    for a, (n, k, role) in sorted(v.roots.items()):
        model = v.models[a]
        helper, why = v.group(a)
        selected, basis = choice(v, a)
        assigned = [p for p in selected if p is not None]
        require(len(assigned) == len(set(assigned)), "distinct compiler identities")
        for pos, (p, dims) in enumerate(zip(selected, v.widths(a), strict=True)):
            if p is None:
                continue
            require(p in v.desc and v.desc[p][:2] == dims, f"width {a:#x} field {pos} at {p:#x}")
            if hex(p) not in details:
                details[hex(p)] = dict(words=v.desc[p], external=v.refs.get(p, []))
        require(frame(v.e.frame(a)) == model["frame"], f"unwind {a:#x}")
        targets = selected + [helper]
        blob = place(a, model, targets)
        rows.append(dict(start=a, model=k, role=role, targets=targets, helper=why, basis=basis,
                         parents=v.parents[a], section=model["section"], forecast=blob.hex()))
    return dict(target_sha256=TARGET, rows=rows, assignments=details, external=v.snapshot())


def double():
    zero = forecast(0)
    other = forecast(0xcc)
    require(dump(zero) == dump(other), "fill-dependent predictions")
    return zero


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args()
    result = double()
    path = HERE / "forecast.json"
    raw = dump(result)
    if args.freeze:
        with path.open("xb") as out:
            out.write(raw)
    require(raw == path.read_bytes(), "prediction mismatch")
    print(f"#115 {TARGET}")
    for row in result["rows"]:
        print(hex(row["start"]), row["model"], row["basis"]["rule"],
              *[hex(a) if a is not None else "?" for a in row["targets"]])
    print("two fills, frozen", sha(raw))
