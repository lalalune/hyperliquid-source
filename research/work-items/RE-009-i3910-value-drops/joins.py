"""FDE, reference and address-order constraints for duplicate release specializations."""
from bisect import bisect_right
from itertools import chain

from helpers import constants, patterns, runtime
from scope import GROUP, SUBJECTS, TEXT, Search, decode, one, require, unique


def following(xs, va):
    return xs[bisect_right(xs, va)]


def diagnostics(s, constants):
    jumps, messages, locations = constants
    assigned = {}
    controls = []
    for i, (m, loc) in enumerate(zip(messages, locations, strict=True)):
        uses = s.used[m]
        require([a+7 for a in uses] == s.used[loc], "diagnostic rank disagreement")
        for p in uses:
            block = s.text[p-1-TEXT:p+13-TEXT]
            ins = decode(block, p-1)
            require(len(ins) == 2 and all(j.mnemonic == "lea" and j.size == 7 for j in ins),
                    "diagnostic LEA pair")
        if uses:
            controls.append([i, min(uses), max(uses)])
    # Both data lists appear in the same order as disjoint users in .text.
    require(all(a[2] < b[1] for a, b in zip(controls, controls[1:])), "message cluster order")
    require(len(controls) == 30, "outside diagnostic controls")
    # Hold out whole duplicate ranges. The first message following a compiler
    # jump table gives a prediction independent of retained usage.
    for a, q in jumps.items():
        index = bisect_right(messages, q)
        require(q+16 <= messages[index], "table boundary")
        assigned[a] = dict(table=q, message=messages[index], location=locations[index])
    used = {w["message"] for w in assigned.values()}
    require(len(used) == 7 and {m for m in messages if not s.used[m]} <= used, "unused diagnostics")
    shared = one(v for v in assigned.values() if s.used[v["message"]])
    require(len(s.used[shared["message"]]) == 2, "shared diagnostic")
    # Five disjoint 330/748 callers test first-following message selection.
    checks = {}
    for a in s.hits["env330"]+s.hits["env748"]:
        leaves = [i.address+1 for i in decode(s.code(a), a)
                  if i.mnemonic == "lea" and i.disp_size == 4 and i.size == 7 and "rip" in i.op_str]
        first = leaves[0]
        q = next(i.address+i.size+i.disp for i in decode(s.code(a), a) if i.address+1 == first)
        m = following(messages, q)
        require(leaves[1::2] and set(leaves[1::2]) <= set(s.used[m]), "outside table association")
        checks[hex(a)] = [q, m]
    return assigned, dict(messages=messages, locations=locations, clusters=controls,
                          table_controls=checks, shared=shared)


def partitions(s):
    """Derive disjoint caller intervals from repeated, unrelated map helpers."""
    data = []
    for rank in range(3):
        refs = {}
        for key in ("dying", "inner_iter", "inner_slices"):
            xs = s.hits[key]
            require(len(xs) == 3, "three repeated map helpers")
            a = xs[rank]
            sites = s.used[a]
            for site in sites:
                p = s.owner(site)
                require(p is not None and s.edge(p, site-p) == a, "non-call map witness")
            refs[key] = (min(sites), max(sites))
        data.append(dict(start=min(x[0] for x in refs.values()), end=max(x[1] for x in refs.values()),
                         sources=refs))
    require(all(x["end"] < y["start"] for x, y in zip(data, data[1:])), "overlapping map families")
    return data


def rank(bounds, a):
    return one(i for i, b in enumerate(bounds) if b["start"] <= a <= b["end"])


def map_roles(s, bounds):
    h = s.hits
    choices = {}
    tests = {}
    outer = sorted(GROUP[430]+tuple(h["430"]))
    guards = sorted(GROUP[411]+tuple(h["411"]))
    slices = sorted(GROUP[388]+tuple(h["388"]))
    for i, (it, guard, sl) in enumerate(zip(outer, guards, slices, strict=True)):
        dying, inner, entries = (h[k][i] for k in ("dying", "inner_iter", "inner_slices"))
        require(guard < dying < it < entries < sl and all(rank(bounds, p) == i
                for p in (guard, dying, inner, it, entries)), "map local order")
        pairs = [p for p in h["pair_item"] if entries < p < sl]
        pair = one(pairs)
        require(s.edge(pair, 0x96) == inner and
                all(s.edge(pair, off) == entries for off in (0xba, 0xc5, 0x103)), "pair helpers")
        require(not s.used[guard] if guard in SUBJECTS else s.used[guard] == [it+0x19b],
                "guard retained uses")
        common = dict(inner_iter=inner, inner_slices=entries)
        if it in SUBJECTS:
            choices[it] = dict(**common, dying=dying, guard=guard)
            choices[guard] = dict(**common, dying=dying)
            choices[sl] = dict(**common, pair_item=pair)
        else:
            for p in (it, guard):
                require(s.edge(p, 0x19) == s.edge(p, 0x9d) == dying and s.edge(p, 0x92) == inner
                        and s.edge(p, 0x120) == s.edge(p, 0x12b) == entries, "earlier cleanup")
            require(s.edge(it, 0x19b) == guard and s.edge(sl, 0x16c) == pair
                    and s.edge(sl, 0x81) == inner and s.edge(sl, 0xf1) == entries, "earlier map roles")
    for p in h["map"]:
        i = rank(bounds, p)
        require(s.edge(p, 0x95) == outer[i] and all(s.edge(p, off) == slices[i]
                for off in (0xb9, 0xc4, 0x102)), "map wrapper family")
        tests[hex(p)] = [outer[i], slices[i]]
    for p in h["pair_item"]:
        i = rank(bounds, p)
        require(s.edge(p, 0x96) == h["inner_iter"][i] and all(s.edge(p, off) == h["inner_slices"][i]
                for off in (0xba, 0xc5, 0x103)), "pair family")
        tests[hex(p)] = [h["inner_iter"][i], h["inner_slices"][i]]
    return choices, tests

def block_roles(s, bounds):
    h = s.hits
    choices = {}
    by_rank = {}
    vector_controls = {}
    for i, b in enumerate(bounds):
        observed = {}
        for key, second in (("envvec", 0x90), ("nested", 0x90)):
            rows = {}
            for p in h[key]:
                if b["start"] <= p <= b["end"]:
                    rows[p] = s.edge(p, 0x30)
                    require(rows[p] == s.edge(p, second), "normal versus unwinding vector")
            observed[key] = unique(rows.values())
            vector_controls.update({hex(p): q for p, q in rows.items()})
        target = unique(observed.values())
        require(target in h["env330"]+h["env748"] and rank(bounds, target) == i, "drop family")
        by_rank[i] = target
    require(len(set(by_rank.values())) == 3 and len(vector_controls) == 18, "repeated wrappers")
    # The conversion caller, wire iterator and converted vector are before
    # the first map cluster. The collector is their only surviving owner.
    collector = one(GROUP[427])
    owner = unique(s.owner(q) for q in s.used[collector])
    require(collector < bounds[0]["start"] and s.edge(owner, 0x78) == collector, "conversion caller")
    wire = one(h["wire"])
    vec = one(p for p in h["envvec"] if not s.used[p])
    early = s.edge(vec, 0x30)
    require(not s.used[wire] and early == s.edge(vec, 0x90) and early in GROUP[1056]
            and wire < collector < early < vec < bounds[0]["start"], "unused vectors")
    choices[collector] = dict(wire=wire, envvec=vec)
    admission = s.edge(owner, 0x1e7)
    require(admission == one(p for p in GROUP[429]+GROUP[446] if p < bounds[0]["start"]),
            "converted block")
    blocks = sorted(list(GROUP[429]+GROUP[446])+h["block125"]+h["block430"]+h["long_block"])
    intervals = {}
    for p in blocks:
        header = following(h["header"], p)
        intervals[p] = header
        if p in SUBJECTS:
            tx = early if p == admission else by_rank[rank(bounds, p)]
            row = dict(envelope=tx, header=header)
            if p in GROUP[429]:
                row["option"] = one(w for w in h["option"] if p < w < header)
            choices[p] = row
        else:
            if p in h["block125"]:
                require(s.edge(p, 0x10) == s.edge(p, 0x4d) == header
                        and s.edge(p, 7) in h["envvec"] and s.edge(s.edge(p, 7), 0x30)
                        == by_rank[rank(bounds, p)], "125-byte disjoint body")
            else:
                site = 0x178 if p in h["block430"] else 0x188
                require(s.edge(p, site) == header and s.edge(p, 0x30) == s.edge(p, site-40),
                        "unrolled disjoint body")
                if p >= bounds[0]["start"]:
                    require(s.edge(p, 0x30) == by_rank[rank(bounds, p)], "disjoint body family")
    require(s.edge(owner, 0x227) == intervals[admission], "conversion ommers")
    # The analogous two wire BlockBody callers have another element stride
    # and share the ommer and withdrawal field specializations.
    wire_controls = {}
    for p in (0x3f38bf0, 0x4232570):
        a = one(a for a in GROUP[429] if a < p < intervals[a])
        require(s.edge(p, 0x188) == choices[a]["header"] and s.edge(p, 0x194) == choices[a]["option"]
                and s.edge(p, 0x30) == s.edge(p, 0x160) != choices[a]["envelope"]
                and s.extents[s.edge(p, 0x30)] == 637, "wire variant")
        wire_controls[hex(p)] = [a, s.edge(p, 0x30)]
    controls = {}
    for p in list(GROUP[80])+h["80"]:
        block = one(a for a, end in intervals.items() if a < p < end)
        if p in SUBJECTS:
            choices[p] = dict(block=block)
        else:
            require(s.edge(p, 0x2b) == s.edge(p, 0x3d) == block, "wrapper choice")
            controls[hex(p)] = block
    require(len(controls) == 11, "wrapper controls")
    # Direct disjoint co-uses. Include a separate caller of the 430-byte alternative.
    direct = {}
    for p, off, second in [(0x41d5d90, 0x230, 0x329), (0x434b9f0, 0x372, 0x38c)]:
        block = s.edge(p, off)
        if p == 0x434b9f0:
            block = s.edge(block, 0xe0)
        wrapper = s.edge(p, second)
        require(choices[wrapper]["block"] == block, "independent pair")
        direct[hex(p)] = [block, wrapper]
    return choices, dict(clusters=by_rank, vector_controls=vector_controls,
                         conversion=owner, header_intervals=intervals, wire_controls=wire_controls,
                         wrapper_controls=controls, direct=direct)


def solve(inputs, text):
    s = Search(text)
    patterns(s, inputs)
    const = constants(inputs[1056])
    watch = set(SUBJECTS) | set(chain.from_iterable(s.hits.values())) | set(const[1]+const[2])
    s.survey(watch | {0x231bc30, 0x6449510, 0x2b2be60})
    bounds = partitions(s)
    maps, map_controls = map_roles(s, bounds)
    blocks, block_controls = block_roles(s, bounds)
    tx, checks = diagnostics(s, const)
    choices = maps | blocks | tx
    require(choices.keys() == SUBJECTS.keys(), "complete assignments")
    return dict(assignments=choices, runtime=runtime(s), map_controls=map_controls,
                block_controls=block_controls, diagnostics=checks, clusters=bounds,
                shapes=s.hits, references={hex(a): refs for a, refs in s.used.items()})
