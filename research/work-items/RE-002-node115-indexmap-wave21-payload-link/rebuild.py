"""Resolve Wave 21 IndexMapCore insertions with payload-specific layouts."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-core-link/rebuild.py"))
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-cleanup-link/rebuild.py"))
W, Q, J, R, S, T, F, digest, fields, read, require = (
    K[k] for k in ("W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
RESERVES, GROW, REHASH = K["RESERVES"], K["GROW"], K["REHASH"]


def assign(p, runs, compiled):
    first, second, third = [r["events"] for r in runs]
    require([len(run) for run in (first, second, third)] == [29, 27, 32], "outside insertion counts")
    slots = sorted({e["reserve"] for e in third.values()})
    left = sorted(v for v in p.rows if v < min(second))
    right = sorted(set(p.rows)-set(left))
    order = dict(zip(sorted(left+list(first)), slots, strict=True))
    require(all(order[v] == e["reserve"] == e["grow"]+8 for v, e in first.items()), "ascending first run")
    keys = {p.rows[v]["source"]["body_sha256"]: order[v] for v in left}
    plans = {v: dict(run=0, grow=order[v]-8, reserve=order[v]) for v in left}
    available = set(slots) - {e["grow"]+8 for e in second.values()}
    require(len(available) == 5 and set(keys.values()) <= available, "remaining slots")
    available -= set(keys.values())
    for v in right:
        key = p.rows[v]["source"]["body_sha256"]
        if key in keys:
            slot = keys[key]
        else:
            width = K["width"](p, compiled[key][2])
            slot, = [q for q in available if any(i.mnemonic == "mov" and i.op_str.startswith("r9d, ")
                        and int(i.op_str[5:], 0) == width for i in p.md.disasm(read(p.text, p.got[q-8], 100), 0))]
        plans[v] = dict(run=1, grow=slot-8, reserve=slot)
    require({plans[v]["grow"]+8 for v in right} | {e["grow"]+8 for e in second.values()} ==
            set(slots), "all second run slots")
    return plans, slots


def cleanup(p, runs, slot, size, facts):
    outsiders = sorted(set(p.indirect[slot])-set().union(*(r["events"] for r in runs)))
    references = {}
    for v in outsiders:
        if not min(runs[0]["events"]) < v < min(runs[1]["events"]):
            continue
        a, b = p.inspect(v)[:2]
        if slot-8 not in {t for j, t in b}:
            continue
        calls = [(j, t) for j, t in a if j > p.frames[v]-v-64]
        if len(calls) == 2 and len({t for _, t in calls}) == 1:
            references[v] = calls
    v = max(references)
    dst = references[v][0][1]
    ref = C["cleanup"](p, dst)
    facts.setdefault("payload", {})[slot] = dict(caller=v, options=references, profile=ref)
    return dst


def local(p, first, plan, reference):
    peers = []
    for event in first["events"].values():
        tail = C["tails"](p, event)
        if len(tail) == 3 and len({t for _, t in tail}) == 1:
            peers.append(tail[0][1])
    require(len(peers) >= 3, "outside local drops")
    size = plan["layout"]["width"]
    ref = C["cleanup"](p, reference)
    candidates = {}
    for v, end in p.frames.items():
        if v in p.rows or not 128 <= end-v <= 400 or sum(abs(v-q)<65536 for q in peers)<3:
            continue
        c = C["cleanup"](p, v)
        if c["slots"][:2] != ref["slots"][:2]:
            continue
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, v, end-v), v)]
        if size == 112:
            valid = c["releases"] == [32] and ops.count(("lea", "rsi, [rax + rax*8]")) == 2
        else:
            valid = ("mov", "rsi, qword ptr [r14 + 0x58]") in ops and ("lea", "rbx, [rdi + 0x38]") in ops
        if valid:
            candidates[v] = c
    plan.update(candidates=candidates, peers=peers)
    choices = sorted(candidates)
    if size == 112:
        outside = Q["H"]["outside"](p, set(candidates))
        plan.update(occupied=outside)
        choices = sorted(set(candidates)-{q for _, _, q in outside})
        require(len(choices) == 2, f"two remaining scalar variants {list(map(hex,choices))}")
    else:
        require(size == 160 and len(choices) == 1, "two inline fields")
    return choices

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, lambda w: "IndexMapCore" in w["source_symbol"] and
                                         "11insert_full" in w["source_symbol"] and len(w["relocations"]) > 26)
    require(len(p.rows) == 8, "remaining core insertions")
    assertions = K["markers"](facts)
    roles, compiled = {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in sorted(group.items()):
            obj, t, code, refs = item
            key = digest(code)
            roles[key] = K["helpers"](p, obj, refs)
            compiled[key] = item
    runs, tables = K["outside_runs"](p, roles)
    plans, slots = assign(p, runs, compiled)
    p.md.detail = True
    alternatives, predicted = set(), {}
    for v, plan in sorted(plans.items()):
        key = p.rows[v]["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        run = runs[plan["run"]]
        desc = tables[run["cluster"]]
        plan["layout"] = K["confirm_width"](p, plan["grow"], K["width"](p, code))
        slot = plan["reserve"]
        witnesses = [q for q, e in runs[2]["events"].items() if e["reserve"] == slot]
        require(witnesses and p.got[slot] == p.got[plan["grow"]+8], "outside pair and consistent alias")
        plan.update(witnesses=witnesses, length=p.frames[p.got[slot]]-p.got[slot])
        links = []
        drop_index = 0
        size = plan["layout"]["width"]
        if size != 232:
            reference = cleanup(p, runs, slot, size, facts)
            variants = [reference] if plan["run"] else local(p, runs[0], plan, reference)
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                f = K["location"](p, obj, ref, desc, assertions)
            elif k == 4 and not any(r["offset"] == j for r in roles[key].values()):
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require("drop_in_place" in sec.name and size != 232, "cleanup variant")
                dst = variants[min(drop_index, len(variants)-1)]
                choices = [reference] + list(plan.get("candidates", {}))
                f = F["field"](ref, "cleanup", dst, dict(name=sec.name, sha256=digest(sec.data()),
                       size=len(sec.data()), observed=p.frames[dst]-dst, choices=choices))
                f["basis"] = "outside" if plan["run"] else "layout"
                drop_index += 1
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
        require(drop_index == (0 if size == 232 else 3), "complete cleanup")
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
