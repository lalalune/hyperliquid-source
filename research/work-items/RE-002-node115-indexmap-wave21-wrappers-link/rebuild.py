"""Resolve the remaining Wave 21 IndexMap full-insertion wrappers."""
import argparse
from collections import Counter, defaultdict
import itertools
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
M = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-map-link/rebuild.py"))
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-cleanup-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    M[x] for x in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
RESERVES, GROW, REHASH = K["RESERVES"], K["GROW"], K["REHASH"]


def is_cleanup(p, obj, symbol):
    x, y = p.resolve(obj, symbol)
    return "drop_in_place" in x.get_section(y["st_shndx"]).name


def callers(p, sites, v, size, plan):
    uses = [fn for site, fn, dst in sites if dst == v]
    require(len(uses) == 2, "two independent users")
    shared = set.intersection(*({t for j, t in p.inspect(fn)[0]} for fn in uses))
    common, = [t for t in shared if all(sum(d == t for j, d in p.inspect(fn)[0]) == 2 for fn in uses)]
    profile = C["cleanup"](p, common)
    plan.update(callers=uses, shared=sorted(shared), common=profile)
    if size == 112:
        dst, = [t for t in shared if p.frames[t]-t == 192 and C["cleanup"](p, t)["releases"] == [32]]
        plan.update(cleanup=[dst], options=[dst])
    if size == 56:
        require(profile["releases"][0] == 32, "outside vector drop")
        return profile["releases"][1:]
    if size in (160, 192):
        nested, = [q for q in profile["nested"] if len(C["cleanup"](p, q)["releases"]) >= 4]
        offsets = C["cleanup"](p, nested)["releases"]
        plan.update(vector=offsets)
        return [j-offsets[0] for j in offsets]
    return []


def local(p, plan, offsets, first):
    # Match the external cleanup profile of the paired core insertion near
    # the two callers' common cleanup. Exclude already-used vector variants.
    refs = [C["cleanup"](p, t) for _, t in C["tails"](p, first)]
    require(refs and all(r["releases"] == offsets for r in refs), "payload offsets")
    anchor = plan["common"]["va"]
    pool = {}
    for t, end in p.frames.items():
        if t in p.rows or abs(t-anchor) > 32768 or not 64 <= end-t <= 150:
            continue
        c = C["cleanup"](p, t)
        if c["releases"] == offsets and not c["nested"] and c["slots"] == refs[0]["slots"]:
            pool[t] = c
    outside = Q["H"]["outside"](p, set(pool))
    options = sorted(set(pool) - {dst for site, fn, dst in outside})
    require(len(options) == len({r["va"] for r in refs}) and 1 <= len(options) <= 2, "local cleanup variants")
    require([r["va"] for r in refs] == sorted(r["va"] for r in refs), "bucket before payload")
    plan.update(cleanup=options, options=sorted(pool), outside=outside, references=refs)


def layout(p, runs, compiled):
    first, second, third = [r["events"] for r in runs]
    require([len(run) for run in (first, second, third)] == [32, 32, 21], "excluded all eleven")
    available = {e["reserve"]: v for v, e in first.items() if e["reserve"] not in {e["reserve"] for e in third.values()}}
    require(len(available) == 11 and all(e["grow"]+8 == e["reserve"] for run in (first, third)
                                    for e in run.values()), "eleven remaining adjacent pairs")
    by_width, layouts = defaultdict(list), {}
    for q, target in sorted(available.items()):
        grow = p.got[q-8]
        size, = [int(i.op_str[5:], 0) for i in p.md.disasm(read(p.text, grow, 100), 0)
                 if i.mnemonic == "mov" and i.op_str.startswith("r9d, ")]
        by_width[size].append(q)
        layouts[q] = K["confirm_width"](p, q-8, size)
        layouts[q].update(core=target, rehash=p.got[q])
    require(len({p.got[q] for q in by_width[24]}) == len({p.got[q-8] for q in by_width[24]}) == 1,
            "folded 24-byte helpers")
    sites = Q["H"]["outside"](p, set(p.rows))
    paired = Q["H"]["outside"](p, set(available.values()))
    plans = {}
    for v, row in sorted(p.rows.items()):
        code = compiled[row["source"]["body_sha256"]][2]
        size = K["width"](p, code)
        options = by_width[size]
        plan = plans[v] = dict(size=size, slots=options)
        offsets = callers(p, sites, v, size, plan)
        if size == 56:
            candidates = [q for q in options if all(C["cleanup"](p, t)["releases"] == offsets
                          for _, t in C["tails"](p, first[available[q]]))]
            chosen, = candidates
            basis = "cleanup"
        elif size == 48:
            order = sorted((fn, q) for _, fn, t in paired for q in options if available[q] == t)
            require(len(order) == 2 and all(p.frames[fn]-fn == 390 for fn, q in order), "two 390-byte users")
            rank = sorted(q for q in p.rows if p.rows[q]["source"]["body_sha256"] == digest(code)).index(v)
            plan.update(order=order)
            chosen = order[rank][1]
            basis = "caller order"
        elif size == 24:
            chosen = options[0]
            basis = "folded permutation"
        else:
            chosen, = options
            basis = "stride"
        plan.update(slot=chosen, basis=basis)
        if offsets:
            local(p, plan, offsets, first[available[chosen]])
    return plans, layouts


def folded(p, plans, compiled, predicted, alternatives):
    # Four distinct slot pairs point to exactly the same two functions.
    # Try every bijection and check whole candidate digests, never extract
    # displacements from the four measured functions.
    group = sorted(v for v, plan in plans.items() if plan["size"] == 24)
    require(len(group) == 4, "four folded wrappers")
    options = plans[group[0]]["slots"]
    variants = {}
    for v in group:
        key = p.rows[v]["source"]["body_sha256"]
        variants[v] = {}
        for q in options:
            code = bytearray(compiled[key][2])
            for f in predicted[v][0]:
                dst = {REHASH: q, GROW: q-8}.get(f["role"], f["destination"])
                j = f["offset"]
                struct.pack_into("<i", code, j, dst+f["addend"]-v-j)
            variants[v][q] = digest(code)
    hypotheses = [dict(slots=list(seq), matched=[v for v, q in zip(group, seq, strict=True)
                   if variants[v][q] == p.rows[v]["target_body_sha256"]]) for seq in itertools.permutations(options)]
    success, = [h for h in hypotheses if h["matched"] == group]
    for v, q in zip(group, success["slots"], strict=True):
        plans[v]["slot"] = q
        for f in predicted[v][0]:
            if f["role"] in (GROW, REHASH):
                j = f["offset"]
                chosen = q-8 if f["role"] == GROW else q
                alternatives.add((v, j, f["destination"]))
                alternatives.discard((v, j, chosen))
                f["destination"] = chosen
    return dict(order=group, variants=variants, hypotheses=hypotheses)

def compare(args):
    p = S["Placement"](args.build)
    rows = json.loads((args.wave / "windows.json").read_bytes())["records"]
    count = Counter(r["source_body_sha256"] for r in rows)
    reg, programs, facts = W["prepare"](p, args, lambda w: "IndexMap$" in w["source_symbol"] and
                                        "11insert_full" in w["source_symbol"] and
                                        (len(w["relocations"]) not in (27, 29)
                                         or count[w["source_body_sha256"]] > 1))
    require(len(p.rows) == 11, "eleven remaining map wrappers")
    mapping = K["markers"](facts)
    roles, compiled = {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in sorted(group.items()):
            obj, t, code, refs = item
            key = digest(code)
            roles[key] = K["helpers"](p, obj, refs)
            compiled[key] = item
    runs, tables = K["outside_runs"](p, roles)
    p.md.detail = True
    plans, layouts = layout(p, runs, compiled)
    run = runs[2]
    desc = tables[run["cluster"]]
    calls = M["hashers"](p, reg, run["events"])
    predicted, alternatives = {}, set()
    for v, plan in sorted(plans.items()):
        key = p.rows[v]["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        links = []
        drop_index = 0
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name == ".rodata.cst16":
                    f = M["vector"](p, obj, ref)
                else:
                    f = K["location"](p, obj, ref, desc, mapping)
            elif j in [r["offset"] for r in roles[key].values()]:
                name, = [n for n, r in roles[key].items() if r["offset"] == j]
                if name in RESERVES:
                    addr = run["reserves"][RESERVES.index(name)]
                    choices = roles[key][name]["candidates"]
                    require(addr in choices, "matching reserve")
                else:
                    addr = plan["slot"]-8 if name == GROW else plan["slot"]
                    choices = [q-8 if name == GROW else q for q in layouts]
                f = F["field"](ref, name, addr, roles[key][name]["sha256"])
                f["basis"] = "outside" if name in RESERVES else plan["basis"]
            elif k == 4 and is_cleanup(p, obj, s):
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                dst = plan["cleanup"][min(drop_index, len(plan["cleanup"])-1)]
                choices = plan["options"]
                f = F["field"](ref, "cleanup", dst, dict(compiled=digest(sec.data()), size=len(sec.data()),
                                target_size=p.frames[dst]-dst))
                f["basis"] = "outside"
                drop_index += 1
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                n = len(sec.data())
                require(k == 4 and n == 471, f"key hash {k} {n} {sec.name}")
                choices = J["compatible"](p, sec.data(), [(u, h, b, 4) for u, h, b, z in fields(x, y)])
                options = [d for d in calls if ("Hasher" in reg[d]["label"]) == (n == 471)]
                dst = min(options, key=lambda d: abs(p.frames[d]-d-n))
                plan["hash"] = dict(name=sec.name, size=n, digest=digest(sec.data()), alternatives=choices,
                                    candidates=options, selected=dst, length=p.frames[dst]-dst)
                choices = set(choices) | set(options)
                f = F["field"](ref, "hash", dst, n)
                f["basis"] = "outside"
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    facts["folded"] = folded(p, plans, compiled, predicted, alternatives)
    require({plan["slot"] for plan in plans.values()} == set(layouts), "all eleven assignments")
    facts.update(runs=runs, plans=plans, roles=roles, layouts=layouts, hashers=calls)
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
