"""Pair distinct Wave 21 map wrappers with outside IndexMapCore users."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-core-link/rebuild.py"))
W, Q, J, R, S, T, F, digest, fields, read, require = (
    K[x] for x in ("W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
RESERVES, GROW, REHASH = K["RESERVES"], K["GROW"], K["REHASH"]


def signature(p, code):
    return Counter((i.mnemonic, i.op_str) for i in p.md.disasm(code, 0) if "rip" not in i.op_str and
                   i.mnemonic != "call" and not i.mnemonic.startswith("j"))


def layout(p, runs, compiled, roles):
    first, second, third = [r["events"] for r in runs]
    require([len(run) for run in (first, second, third)] == [32, 32, 22], "disjoint insertion runs")
    slots = [e["reserve"] for e in first.values()]
    require(slots == sorted(set(slots)) and
            all(e["grow"]+8 == e["reserve"] for run in (first, third) for e in run.values()), "ascending first run")
    available = set(range(min(slots), max(slots)+1, 16)) - {e["reserve"] for e in third.values()}
    require(len(available) == 11 and len(available-set(slots)) == 1, "remaining pairs")
    by_width, evidence = defaultdict(list), {}
    for q in sorted(available):
        dst = p.got[q-8]
        ins = list(p.md.disasm(read(p.text, dst, p.frames[dst]-dst), dst))
        stride, = [int(i.op_str[5:], 0) for i in ins if i.mnemonic == "mov" and i.op_str.startswith("r9d, ")]
        by_width[stride].append(q)
        evidence[q] = K["confirm_width"](p, q-8, stride)
        users = [v for v, e in first.items() if e["reserve"] == q]
        if users:
            user, = users
            evidence[q].update(user=user, length=p.frames[user]-user)
    plans = {}
    for v, row in p.rows.items():
        key = row["source"]["body_sha256"]
        code = compiled[key][2]
        stride = K["width"](p, code)
        opts = by_width[stride]
        tie = {}
        exact = [q for q in opts if p.got[q] in roles[key][REHASH]["candidates"]]
        if exact:
            chosen, = exact
            basis = "unique rehash"
        elif len(opts) == 1:
            chosen, = opts
            basis = "unique stride"
        elif stride == 32:
            chosen, = [q for q in opts if "user" in evidence[q]]
            basis = "other 32-byte pair"
        else:
            group = sorted((len(c[2]), k) for k, c in compiled.items() if K["width"](p, c[2]) == stride)
            order = sorted((evidence[q]["length"], q) for q in opts)
            require(len(group) == len(order) == 2 and order[0][0] < order[1][0], "two distinct choices")
            rank = group.index((len(code), key))
            compiled_ops = signature(p, code)
            for _, q in order:
                entry = evidence[q]
                raw = read(p.text, entry["user"], entry["length"])
                tie[q] = sum((compiled_ops & signature(p, raw)).values())
            chosen, = [q for q in tie if tie[q] == max(tie.values())]
            basis = "instruction overlap"
            if chosen != order[rank][1]:
                evidence[chosen]["rejected_length_rank"] = order[rank][1]
        plans[v] = dict(slot=chosen, size=stride, basis=basis, options=opts, overlap=tie, rehash=p.got[chosen],
                        rehash_length=p.frames[p.got[chosen]]-p.got[chosen])
    require({q["slot"] for q in plans.values()} == available, "one-to-one layouts")
    return plans, evidence


def hashers(p, reg, third):
    calls = defaultdict(list)
    for v in third:
        for j, dst in p.inspect(v)[0]:
            if dst in reg and ("Hasher" in reg[dst]["label"] or
                               ("indexmap" in reg[dst]["label"] and "4hash" in reg[dst]["label"])):
                calls[dst].append([v, j])
    for q in calls:
        require(reg[q]["target_body_sha256"] == digest(read(p.text, q, p.frames[q]-q)), "hash helper identity")
    return calls


def vector(p, obj, ref):
    j, k, a, s = ref
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    pos = y["st_value"]
    data = sec.data()[pos:pos+16]
    require(sec.name == ".rodata.cst16" and len(data) == 16 and not pos % 16, "aligned compiler vector")
    hits = []
    i = -1
    while (i := p.ro.find(data, i+1)) >= 0:
        if not (p.base+i) % 16:
            hits.append(p.base+i)
    addr, = hits
    return F["field"](ref, "vector", addr, data.hex())

def compare(args):
    p = S["Placement"](args.build)
    rows = json.loads((args.wave / "windows.json").read_bytes())["records"]
    count = Counter(r["source_body_sha256"] for r in rows)
    reg, programs, facts = W["prepare"](p, args, lambda w: "IndexMap$" in w["source_symbol"] and
                                        "11insert_full" in w["source_symbol"] and len(w["relocations"]) in (27, 29)
                                        and count[w["source_body_sha256"]] == 1)
    require(len(p.rows) == 11, "eleven distinct map wrappers")
    mapping = K["markers"](facts)
    roles, compiled = {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in sorted(group.items()):
            obj, t, code, refs = item
            key = digest(code)
            roles[key] = K["helpers"](p, obj, refs)
            compiled[key] = item
    runs, tables = K["outside_runs"](p, roles)
    plans, layouts = layout(p, runs, compiled, roles)
    run = runs[2]
    desc = tables[run["cluster"]]
    calls = hashers(p, reg, run["events"])
    predicted, alternatives = {}, set()
    for v, plan in sorted(plans.items()):
        key = p.rows[v]["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name == ".rodata.cst16":
                    f = vector(p, obj, ref)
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
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                n = len(sec.data())
                require(k == 4 and n in (355, 388, 471), "key hash")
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
