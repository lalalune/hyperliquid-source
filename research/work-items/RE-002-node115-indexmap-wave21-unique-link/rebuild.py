"""Place the Wave 21 RefMut::insert_unique monomorphizations."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
M = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-map-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    M[k] for k in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "0a033935177dd7bbcdd2679238fde4e31bbec379f7afdf140a492ef86c0bf8cc"


def reserve_roles():
    data = (K["PACKET"] / "linked-comparison.json").read_bytes()
    require(digest(data) == BASE, "core insertion helper census")
    return json.loads(data)["roles"]


def helpers(p, obj, refs):
    roles = {}
    for j, k, a, s in refs:
        if k == 2 or s.name in p.imports or "panicking" in s.name:
            continue
        x, y = p.resolve(obj, s)
        sec = x.get_section(y["st_shndx"])
        key, = [key for key in ("reserve_rehash", "grow_one", "finish_grow", "drop_in_place", "4drop17h")
                if key in sec.name]
        if key == "4drop17h":
            key = "btree_drop"
        if key not in roles:
            layout = [(u, h, b, 4) for u, h, b, _ in fields(x, y)]
            hits = sorted(J["compatible"](p, sec.data(), layout))
            roles[key] = dict(fields=[], sha256=digest(sec.data()), length=len(sec.data()),
                              symbol=T["report_name"](sec.name), hits=hits)
        require(digest(sec.data()) == roles[key]["sha256"], "consistent compiler role")
        roles[key]["fields"].append(j)
    return roles


def select_pair(p, runs, code, roles):
    widths = [int(i.op_str[5:], 0) for i in p.md.disasm(code, 0) if i.mnemonic == "mov" and
              i.op_str.startswith("r9d, ")]
    size, = set(widths)
    require(len(widths) == 2, "two growth widths")
    grow = roles["grow_one"]["hits"]
    rehash = roles["reserve_rehash"]["hits"]
    evidence = {}
    signature = M["signature"](p, code)
    for u, e in runs[0]["events"].items():
        q = e["reserve"]
        site = p.got[q-8]
        if grow and site not in grow or rehash and p.got[q] not in rehash:
            continue
        if not any(i.mnemonic == "mov" and i.op_str.startswith("r9d, ") and int(i.op_str[5:], 0) == size
                   for i in p.md.disasm(read(p.text, site, 100), 0)):
            continue
        matches = []
        for run in runs:
            v, = [v for v, e in run["events"].items() if e["grow"]+8 == q]
            other = M["signature"](p, read(p.text, v, p.frames[v]-v))
            matches.append(dict(caller=v, common=sum((signature & other).values())))
        evidence[q] = matches
    winners = []
    for i in range(3):
        score = max(entries[i]["common"] for entries in evidence.values())
        winner, = [q for q in evidence if evidence[q][i]["common"] == score]
        winners.append(winner)
    slot, = set(winners)
    return dict(slot=slot, width=size, stride=K["confirm_width"](p, slot-8, size), evidence=evidence)


def finish(p, v, hits):
    candidates = {}
    for u in p.frames_sorted:
        if u in p.rows or abs(u-v) > 16384 or not 900 <= p.frames[u]-u <= 1200:
            continue
        direct, indirect, locs, info = p.inspect(u)
        calls = [(j, dst) for j, dst in direct if dst in hits]
        if len(calls) != 2 or calls[0][1] != calls[1][1] or len(locs) < 5:
            continue
        slots = {q for _, q in indirect}
        if any(q-8 in slots and p.got.get(q-8) in p.frames and p.frames[p.got[q-8]]-p.got[q-8] == 100
               for q in slots):
            candidates[u] = dict(info, calls=calls)
    witnesses = sorted(candidates, key=lambda q: abs(v-q))[:2]
    require(len(witnesses) == 2, "two outside finish users")
    chosen, = {candidates[u]["calls"][0][1] for u in witnesses}
    return chosen, [candidates[u] for u in witnesses]

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, lambda w: "13insert_unique" in w["source_symbol"])
    require(len(p.rows) == 6, "remaining unique insertions")
    runs, tables = K["outside_runs"](p, reserve_roles())
    require([len(r["events"]) for r in runs] == [32, 32, 32], "outside insertion sets")
    alternatives, predicted, compiled, plans, roles = set(), {}, {}, {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in sorted(group.items()):
            obj, t, code, refs = item
            key = digest(code)
            compiled[key] = item
            methods = roles[key] = helpers(p, obj, refs)
            plan = plans[v] = select_pair(p, runs, code, methods)
            slot = plan["slot"]
            finish_addr, plan["finish"] = finish(p, v, methods["finish_grow"]["hits"])
            which = min(range(3), key=lambda i: abs(v-plan["evidence"][slot][i]["caller"]))
            user = plan["evidence"][slot][which]["caller"]
            table = tables[runs[which]["cluster"]]
            plan.update(user=user, run=which)
            targets = dict(reserve_rehash=slot, grow_one=slot-8, finish_grow=finish_addr)
            for name in ("drop_in_place", "btree_drop"):
                if name in methods:
                    tail = [(j, d) for j, d in p.inspect(user)[0] if j >= p.frames[user]-user-80]
                    dst, = {d for j, d in tail}
                    require(len(tail) == 3 and dst not in p.rows and not methods[name]["hits"], "outside drop triple")
                    targets[name] = dst
                    plan.update(cleanup=tail, length=p.frames[dst]-dst, sha256=digest(read(p.text, dst, p.frames[dst]-dst)))
            links = []
            for ref in refs:
                j, k, a, s = ref
                choices = []
                if s.name in p.imports or "panicking" in s.name:
                    f = R["static_link"](p, obj, ref, {})
                elif k == 2:
                    f = K["location"](p, obj, ref, table, {})
                else:
                    role, = [n for n, h in methods.items() if j in h["fields"]]
                    addr = targets[role]
                    if role in ("grow_one", "reserve_rehash"):
                        choices = [e["grow" if role == "grow_one" else "reserve"] for e in runs[0]["events"].values()]
                    elif role == "finish_grow":
                        choices = methods[role]["hits"]
                    else:
                        choices = [d for q in plan["evidence"][slot] for off, d in p.inspect(q["caller"])[0]
                                   if off >= p.frames[q["caller"]]-q["caller"]-80]
                    f = F["field"](ref, role, addr, methods[role]["sha256"])
                    f["basis"] = "outside"
                alternatives.update((v, j, dst) for dst in choices if dst != f["destination"])
                links.append(f)
            predicted[v] = links, []
    facts.update(source=BASE, runs=runs, plans=plans, roles=roles)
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
