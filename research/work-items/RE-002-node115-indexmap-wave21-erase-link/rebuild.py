"""Recover Wave 21 IndexMap entry, lookup and swap removal calls."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-drop-link/rebuild.py"))
I, Q, J, R, S, T, F, digest, fields, read, require = (
    W[k] for k in ("I", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)


def instructions(p, v):
    require(v not in p.rows, "outside FDE")
    return list(p.md.disasm(read(p.text, v, p.frames[v]-v), v))


def direct(ins):
    return {i.address: int(i.op_str, 16) for i in ins if i.mnemonic == "call" and i.op_str.startswith("0x")}


def observations(p, compiled, facts):
    wrappers = {v for v, r in p.rows.items() if r["end"]-v in (235, 310)}
    sites = Q["H"]["outside"](p, wrappers)
    plans, finish = {}, {}
    for v, r in p.rows.items():
        if "18swap_remove_finish" not in r["label"]:
            continue
        raw = compiled[r["source"]["body_sha256"]][2]
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(raw, 0)]
        widths = {40: ("lea", "r9, [rdx + rdx*4]"), 48: ("lea", "r9, [rdx + rdx*2]"),
                  72: ("lea", "r9, [rdx + rdx*8]"), 112: ("imul", "r8, rdx, 0x70")}
        size, = [width for width, op in widths.items() if op in ops]
        if size == 48:
            require(("shl", "r9, 4") in ops, "three times sixteen")
        finish[size] = v
    require(len(finish) == 4, "four removal layouts")
    for site, fn, v in sorted(sites):
        ins = instructions(p, fn)
        calls = direct(ins)
        prior = {i.address: (i.mnemonic, i.op_str) for i in ins if site-160 < i.address < site}
        proof = dict(caller=fn, site=site)
        if p.frames[v]-v == 310:
            targets = {dst for s, dst in calls.items() if s < site and dst in p.frames and p.frames[dst]-dst == 363}
            chosen, = targets
            uses = [s for s, dst in calls.items() if s < site and dst == chosen]
            require(len(uses) == 2 and chosen not in p.rows, "two earlier key hashes")
            proof.update(hash=chosen, calls=uses)
        elif ("lea", "rdx, [rdi + rdi*2]") in prior.values() and ("shl", "rdx, 4") in prior.values():
            proof["stride"] = 48
        elif ("lea", "rax, [rdi + rdi*4]") in prior.values():
            proof["stride"] = 40
        else:
            move, = [args for op, args in list(prior.values())[-2:] if op == "lea" and args.startswith("rsi, [rsp")]
            source = move.removeprefix("rsi, ")
            users = [i.address for i in ins if i.address < site and i.mnemonic == "lea" and i.op_str == "rdi, "+source]
            pairs = [(q, s, dst) for q in users for s, dst in calls.items()
                     if q < s < q+30 and dst in p.frames and p.frames[dst]-dst in (971, 1141)]
            load, call, target = pairs[0]
            require(len(pairs) == 1 and target not in p.rows, "same stack entry before removal")
            follow = [(i.address, i.mnemonic, i.op_str) for i in ins if call < i.address < call+120]
            tag, = [width for width, signature in ((72, "rbx, [rdi + rdi*8]"), (112, "rcx, rdi, 0x70"))
                    if any(arg == signature for _, _, arg in follow)]
            proof.update(stride=tag, stack=source, load=load, call=call, insertion=target)
            if tag == 112:
                tail = [(j, d) for j, d in direct(instructions(p, target)).items()
                        if j >= p.frames[target]-64 and d != p.imports["_Unwind_Resume"]]
                cleanup, = {d for j, d in tail}
                require(len(tail) == 2 and cleanup in p.frames and cleanup not in p.rows, "shared cleanup")
                facts["cleanup"] = dict(insertion=target, calls=tail, target=cleanup)
        plans.setdefault(v, []).append(proof)
    require(set(plans) == wrappers, "every wrapper has outside evidence")
    choices = {}
    for v, witnesses in plans.items():
        if "hash" in witnesses[0]:
            addr, = {q["hash"] for q in witnesses}
        else:
            addr, = {finish[q["stride"]] for q in witnesses}
        choices[v] = addr
    require(set(finish.values()) <= set(choices.values()), "one-to-one finish calls")
    facts.update(finish=finish, wrappers=plans)
    return choices


def find_options(p, opts, reg, facts):
    outside = Q["H"]["outside"](p, set(opts))
    other = [(site, fn, dst) for site, fn, dst in outside if fn in reg and
             "16swap_remove_full" in reg[fn]["label"] and direct(instructions(p, fn))[site] == dst]
    used, = {dst for _, _, dst in other}
    selected, = set(opts) - {used}
    require({dst for _, _, dst in outside} == set(opts), "both helpers have outside users")
    matched, = [v for v, r in p.rows.items() if r["end"]-v == 806]
    facts["find"] = dict(outside=outside, other_removal=other, rejected_nearest=min(opts, key=lambda q: abs(q-matched)))
    return selected


def select(w):
    name = w["source_symbol"]
    return any(x in name for x in ("12get_index_of", "5entry17h", "swap_remove"))

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, select)
    require(len(p.rows) == 14, "lookup and swap cohort")
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    desc = I["locations"](p)
    p.starts = sorted(p.frames)
    compiled, symbols = {}, {}
    for group in W["compiler"](p, args, programs, facts):
        for v, item in group.items():
            compiled[digest(item[2])] = item
            symbols[v] = p.symbols
    plans = observations(p, compiled, facts)
    alternatives, predicted = set(), {}
    for v, r in sorted(p.rows.items()):
        p.symbols = symbols[v]
        obj, t, code, refs = compiled[r["source"]["body_sha256"]]
        anchor = facts["witnesses"][v] = W["witness"](p, labels, desc, v, R["RAW"])
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 9:
                _, y, hits = p.function(obj, s)
                dst, = hits
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
            elif k == 4:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                n = len(sec.data())
                choices = sorted(J["compatible"](p, sec.data(), [(u, h, b, 4) for u, h, b, z in fields(x, y)]))
                basis = "outside"
                if "swap_remove_finish" in sec.name:
                    require(n == 465 and not choices, "unmatched finish variant")
                    dst = plans[v]
                    choices = list(facts["finish"].values())
                elif "4hash" in sec.name:
                    require(n == 403 and not choices, "unmatched hash variant")
                    dst = plans[v]
                elif "drop_in_place" in sec.name:
                    require(n == 94 and not choices, "unmatched cleanup variant")
                    dst = facts["cleanup"]["target"]
                elif len(choices) == 2 and "4find" in sec.name:
                    dst = find_options(p, choices, reg, facts)
                else:
                    dst, = choices
                    basis = "direct"
                f = F["field"](ref, "callee", dst, dict(name=sec.name, compiler=digest(sec.data()),
                               size=n, options=choices, observed=p.frames[dst]-dst))
                f["basis"] = basis
            else:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    path, line, col = S["R"]["source_location"](x, y)
                    key, = [name for name in R["PATHS"] if path.endswith(name)]
                    choices = [q for q, label in desc.items() if label == (key, line, col)]
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    if len(code) == 235:
                        facts.setdefault("rejected_nearest", {})[line] = addr
                        addr, = [q for q in choices if not labels[q]]
                    f = F["field"](ref, "location", addr, R["display"]((key, line, col)))
                else:
                    data, choices = p.literal(x, y)
                    require(data == b"index not found", "swap removal message")
                    addr, site = S["closest_reference"](labels, choices, v)
                    f = F["field"](ref, "message", addr, dict(site=site, text=data.decode()))
                f["basis"] = "unused" if len(code) == 235 else "nearest"
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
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
