"""Use the actual paired compiler sections and three disjoint map controls."""
from collect import CL, check, field, load, raw, sha, terminal
from hide import B, CONTROL, Masked, START
from predict import Search, link, only


def function(model, label, key):
    i = model["roles"][label][key]["section"]
    return model["functions"][str(i)]


def sizes(s, data, reg):
    return [int(ops.split(", ")[1], 16) for _, _, ins, ops in s.d.disasm_lite(data, 0)
            if ins == "mov" and ops.startswith(reg+", 0x")]


def ordered(copies, it, a, record):
    if len(copies) == 1:
        return copies[0], "sole iterator"
    if len(copies) != 2:
        return None, "not a pair"
    if not copies[0] < it < a < copies[1]:
        return None, "different placement"
    # The order is fixed by the PIE and the object, unrelated to the subject bytes.
    for metric in ("address", "section"):
        order = [record[k][metric] for k in ("glue", "iterator", "clone", "alternate")]
        check(order == sorted(set(order)), "unsupported compiler order")
    return copies[0], "compiler pair"


def drops(s, fn):
    candidates = s.find(len(raw(fn)), sha(raw(fn)), fn["fields"])
    check(len(candidates) == 38, "196-byte candidate count")
    groups = {}
    for d in candidates:
        iterator = s.edge(d, 98)
        check(iterator == s.edge(d, 135) and s.edge(d, 122) == s.slots["_rjem_sdallocx"],
              "two iterator calls and deallocation")
        ref = s.elf.fdes[iterator]
        check(ref["end"]-iterator == 938, "iterator size")
        seq = sizes(s, s.elf.body(iterator, 938), "esi")
        check(len(seq) == 4 and len(set(seq)) == 1, "iterator deallocation sizes")
        groups.setdefault(iterator, dict(size=seq[0], copies=[]))["copies"].append(d)
    check(len(groups) == 20, "iterator groups")
    return groups


def calibration(s, model, grouped):
    results = {}
    for label in sorted(model["roles"]):
        rec = model["roles"][label]
        root, it = [function(model, label, kind) for kind in ("clone", "iterator")]
        child = function(model, label, "glue")
        # In the independent PIE a *different* clone selects the later Drop method.
        # No target occurrence of that caller outside fields supplies another test.
        other = function(model, label, "different_clone")
        check(not s.find(len(raw(other)), sha(raw(other)), other["fields"]), "unexpected alternate peer")
        check(raw(child) == raw(s.fn["drop"]), "same glue shape")
        inner, leaf, more = sizes(s, raw(root), "edi")[:3]
        check(inner == leaf+96 and leaf == more and sizes(s, raw(it), "esi") == [inner]*4, "tree sizes")
        peers = s.find(len(raw(root)), sha(raw(root)), root["fields"])
        if label == "set":
            check(not peers, "set held out")
            peers = list(START.values())
        if label == "u32":
            check(peers == list(CONTROL), "unlinked map controls")
        cases = {}
        for a in peers:
            iterator = only((pc for pc, r in grouped.items() if r["size"] == inner and
                             abs(a-pc) < 1 << 20), "local iterator by allocation size")
            choices = grouped[iterator]["copies"]
            decision, reason = ordered(choices, iterator, a, rec)
            cases[a] = dict(iterator=iterator, choices=choices, selected=decision, basis=reason)
        results[label] = dict(inner=inner, leaf=leaf, offsets=terminal(root)[0], cases=cases)
    return results


def predict(model, fill):
    elf = Masked(model, fill)
    prior = load(CL/"compiler.json")
    fn = function(model, "set", "clone")
    drop = function(model, "set", "glue")
    # The historic outer diagnostic has no reference inside the clone.
    obj = dict(sources=prior["sources"], data={**model["data"], "outer": prior["data"]["outer"]},
               functions=dict(clone=fn, drop=drop))
    for k, f in obj["functions"].items():
        other = prior["functions"][k]
        check(raw(other) == raw(f) and [r[:3] for r in other["fields"]] == [r[:3] for r in f["fields"]]
              and f["unwind"] == other["unwind"], "historical object geometry")
    s = Search(elf, obj, START)
    s.bindings()
    scanners = s.scanners()
    buckets = s.data_candidates()
    data, regions, siblings = s.sibling_data(buckets)
    check(set(CONTROL) <= siblings, "masked controls remain recognizable")
    groups = drops(s, drop)
    results = calibration(s, model, groups)
    # Only the paired or unique-iterator cases enter the three clone predictions.
    bodies, plans = {}, {}
    for key, a in START.items():
        case = results["set"]["cases"][a]
        scan = scanners[key]["targets"]
        check(case["iterator"] == int(scan["dying"], 16) and
              int(scan["drop_map"], 16) in case["choices"] and
              data[key]["956"]+24 == int(scan["map_location"], 16), "disjoint scanner")
        offsets, name = terminal(fn)
        check(offsets == [1148, 1187] and name in drop["symbols"], "partial map role")
        table = {**s.imports, **dict.fromkeys(fn["symbols"], a)}
        for off, dest in data[key].items():
            sym = field(fn, int(off))
            check(table.setdefault(sym, dest) == dest, "shared Location")
        candidates = {d: link(fn, a, {**table, name: d}) for d in case["choices"]}
        code, fields = candidates[case["selected"]]
        plans[a] = dict(fields=fields, sha256=sha(code), basis=case["basis"],
                        candidates={d: sha(b) for d, (b, _) in candidates.items()})
        bodies[a] = (code, candidates)
    check(plans[B]["basis"] == "compiler pair", "pair required")
    print("fill", hex(fill), "redacted spans", len(elf.spans), "siblings", len(siblings),
          "plans", *(row["sha256"][:12] for row in plans.values()))
    info = dict(unwind=elf.plans, spans=elf.spans, groups=groups, references=s.anchors, regions=regions,
                scanner=scanners, cases=results, plans=plans)
    return info, bodies
