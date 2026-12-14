"""Resolve the two matching runs of Wave 21 IndexMapCore insertions."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-drop-link/rebuild.py"))
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    W[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
VERSION = "531947a9ff8f5b68a4b23e14119ec9ece547d7bc26c1a0d58be7ba601601fb03"
RESERVES = ("17try_reserve_exact", "13reserve_exact")
GROW, REHASH = "8grow_one", "14reserve_rehash"


def markers(facts):
    data = (U["V"]["PACKET"] / "linked-comparison.json").read_bytes()
    require(digest(data) == VERSION, "source line survey")
    releases = json.loads(data)["releases"]
    mapping = {}
    for a, b in zip(releases["2.7.1"]["markers"], releases["2.10.0"]["markers"], strict=True):
        if a["file"] != "src/map/core.rs":
            continue
        require(a["file"] == b["file"] and a["column"] == b["column"] and
                not a["addresses"] and b["addresses"], "outside source locations")
        mapping[a["line"], a["column"]] = b["line"]
    facts["source_lines"] = dict(survey=VERSION, raw="2.7.1", locations="2.10.0")
    require(mapping == {(347, 56): 344, (530, 19): 527}, "two unchanged expressions")
    return mapping


def location(p, obj, ref, table, mapping):
    j, k, a, s = ref
    path, line, col = S["R"]["source_location"](*p.resolve(obj, s))
    name, = [key for key in R["PATHS"] if path.endswith(key)]
    new = mapping.get((line, col), line) if name == R["CORE"] else line
    addr = table[name, new, col]
    return F["field"](ref, "location", addr, dict(file=name.decode(), compiled=line, target=new, column=col))


def width(p, code):
    ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(code, 0)]
    sizes = [int(arg[5:], 0) for (prev, (name, arg)) in zip(ops, ops[1:]) if prev == ("mov", "ecx, 8")
             and name == "mov" and arg.startswith("r8d, ")]
    require(len(sizes) == 2 and sizes[0] == sizes[1], "both aligned reserves agree")
    return sizes[0]


def helpers(p, obj, refs):
    roles = {}
    for j, k, a, s in refs:
        if k == 2 or s.name in p.imports or "panicking" in s.name:
            continue
        x, y = p.resolve(obj, s)
        sec = x.get_section(y["st_shndx"])
        for name in (*RESERVES, GROW, REHASH):
            if name not in sec.name:
                continue
            raw = sec.data()
            hits = J["compatible"](p, raw, [(off, h, b, 4) for off, h, b, z in fields(x, y)])
            roles[name] = dict(offset=j, name=sec.name, length=len(raw), sha256=digest(raw), candidates=sorted(hits))
    require(len(roles) == 4, "four reserve roles")
    return roles


def outside_runs(p, roles):
    p.excluded = set(p.rows)
    U["U"]["outside"](p)
    eligible = [set.intersection(*(set(r[key]["candidates"]) for r in roles.values())) for key in RESERVES]
    sets = defaultdict(dict)
    for slot, callers in sorted(p.indirect.items()):
        for v in sorted(callers):
            direct, indirect, locations, info = p.inspect(v)
            pair = [dst for j, dst in direct if dst in eligible[0] | eligible[1]]
            if len(pair) != 2 or not all(q in opts for q, opts in zip(pair, eligible)) or len(locations) < 6:
                continue
            calls = [(j, q) for j, q in indirect if q == slot or
                     p.got.get(q) in p.frames and p.frames[p.got[q]]-p.got[q] == 100]
            if len(calls) == 2 and calls[1][1] == slot:
                sets[tuple(pair)][v] = dict(info, grow=calls[0][1], reserve=slot, calls=calls)
    _, external, _, tables, groups, _, _ = U["A"]["groups"](p, R["PATHS"])
    runs = []
    for pair, users in sets.items():
        if len(users) < 10:
            continue
        cluster, = {groups[d] for v in users for j, d in external[v]}
        runs.append(dict(reserves=pair, cluster=cluster, events=dict(sorted(users.items()))))
    return sorted(runs, key=lambda r: min(r["events"])), tables


def confirm_width(p, chosen, size):
    q = p.got[chosen]
    require(q not in p.rows and p.frames[q] == q+100, "outside growth")
    ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, q, 100), q)]
    n, = [int(arg[5:], 0) for name, arg in ops if name == "mov" and arg.startswith("r9d, ")]
    require(n == size and ("mov", "r8d, 8") in ops, "grow and insertion layout")
    return dict(va=q, width=n, sha256=digest(read(p.text, q, 100)))


def assign(p, runs):
    first, second, third = [r["events"] for r in runs]
    require([len(r) for r in (first, second, third)] == [25, 25, 32] and
            all(e["grow"]+8 == e["reserve"] for run in (first, third) for e in run.values()), "outside groups")
    slots = sorted({e["reserve"] for e in third.values()})
    require(len(slots) == len(third), "complete independent slot set")
    left = sorted(v for v in p.rows if v < min(second))
    right = sorted(set(p.rows)-set(left))
    order = dict(zip(sorted(left+list(first)), slots, strict=True))
    require(all(order[v] == e["reserve"] for v, e in first.items()) and
            len(left) == len(right) == 7, "rank matches all landmarks")
    keys = {p.rows[v]["source"]["body_sha256"]: order[v] for v in left}
    require(len(keys) == 7, "unique first-run assignment by template")
    plans = {v: dict(run=0, grow=order[v]-8, reserve=order[v]) for v in left}
    for v in right:
        slot = keys[p.rows[v]["source"]["body_sha256"]]
        plans[v] = dict(run=1, grow=slot-8, reserve=slot)
    aliases = defaultdict(list)
    for v in sorted(right+list(second)):
        grow = (plans[v] if v in plans else second[v])["grow"]
        aliases[p.got[grow+8]].append(v)
    for destination, group in aliases.items():
        if len(group) < 2:
            continue
        supplied = {second[v]["reserve"] for v in group if v in second}
        # Two 32-byte layouts have separate growth slots and both helper
        # addresses are folded. With neither variant observed outside in this
        # run, test the lowest compatible slot and retain the other as control.
        shared = min(supplied or {plans[v]["grow"]+8 for v in group})
        require(all(second[v]["reserve"] == shared for v in group if v in second), "outside alias agreement")
        for v in group:
            if v in plans:
                plans[v].update(reserve=shared, aliases=group, policy="outside" if supplied else "lowest slot")
                if not supplied:
                    plans[v]["rejected_first_caller"] = plans[group[0]]["grow"]+8
    return plans, slots

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, lambda w: "IndexMapCore" in w["source_symbol"] and
                                         "11insert_full" in w["source_symbol"] and len(w["relocations"]) == 26)
    require(len(p.rows) == 14, "all paired core insertions without extra cleanup")
    assertions = markers(facts)
    roles, compiled = {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in sorted(group.items()):
            obj, t, code, refs = item
            key = digest(code)
            roles[key] = helpers(p, obj, refs)
            compiled[key] = item
    runs, tables = outside_runs(p, roles)
    plans, slots = assign(p, runs)
    alternatives, predicted = set(), {}
    for v, plan in sorted(plans.items()):
        key = p.rows[v]["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        run = runs[plan["run"]]
        desc = tables[run["cluster"]]
        plan["layout"] = confirm_width(p, plan["grow"], width(p, code))
        slot = plan["reserve"]
        witnesses = [q for q, e in runs[2]["events"].items() if e["reserve"] == slot]
        require(witnesses and p.got[slot] == p.got[plan["grow"]+8], "outside pair and consistent alias")
        plan.update(witnesses=witnesses, length=p.frames[p.got[slot]]-p.got[slot])
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                f = location(p, obj, ref, desc, assertions)
            else:
                name, = [n for n, r in roles[key].items() if r["offset"] == j]
                if name in RESERVES:
                    addr = run["reserves"][RESERVES.index(name)]
                    choices = roles[key][name]["candidates"]
                    require(addr in choices, "matching reserve")
                    basis = "outside"
                else:
                    addr = plan["grow"] if name == GROW else slot
                    choices = [q-8 if name == GROW else q for q in slots]
                    basis = "rank" if plan["run"] == 0 else "paired"
                f = F["field"](ref, name, addr, roles[key][name]["sha256"])
                f["basis"] = basis
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    facts.update(runs=runs, plans=plans, roles=roles)
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
