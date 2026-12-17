"""Link the remaining Wave 2 array insertions and Wave 3 ordered-map wrapper."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-thinlto-capacity-link/rebuild.py"))
V, K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    B[k] for k in ("V", "K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
LENGTHS = {113, 115, 215, 237, 425, 669, 87}
PEERS = {
    "hashbrown-insert": "9e54991757d28292d36a78576629b37565ff95e4be6abc47d87ed18edc01bf57",
    "indexmap-sibling": "bdbc65c8c41c4fa5062b5275f502ea879f62190158674dc65ec6a09c7ed1e216",
    "indexmap-hash-calls": "3dfbb7f69c1bb23ee3d1e68a77e4ff5a3ea2d5ba9ab67211a2ca5a8a1c632cc3",
    "indexmap-vendor-adjacent": "d15b69814deb33d4eadd66272b4f9ef91f0243c5d943ea184c7a68ddb4f6359c"
}


def peers(p, key):
    path = PACKET.parent / ("RE-002-node115-" + key + "-link")
    raw = (path / "linked-comparison.json").read_bytes()
    require(digest(raw) == PEERS[key], "disjoint comparison")
    archive = (path / "linked-code.bin").read_bytes()
    result = {}
    for row in json.loads(raw)["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        n, i = row["length"], row["offset"]
        code = archive[i:i+n]
        require(v not in p.rows and p.frames[v] == v+n and read(p.text, v, n) == code and
                digest(code) == row["linked_sha256"], "complete peer")
        result[v] = row
    return result


def arrays(p, facts):
    pairs = {}
    vectors = set()
    for q, row in peers(p, "hashbrown-insert").items():
        by_role = {f["role"]: f for f in row["fields"]}
        vec = by_role["vector"]
        vectors.add((vec["destination"], vec["support"]))
        slot = by_role["reserve"]["destination"]
        helper = by_role["hash"]["destination"]
        direct, indirect, _, _ = p.inspect(q)
        require((by_role["hash"]["offset"]-1, helper) in direct and
                (by_role["reserve"]["offset"]-2, slot) in indirect, "caller bindings")
        if p.frames[helper]-helper != 106:
            continue
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, q, p.frames[q]-q), q)]
        if ("lea", "rcx, [rcx + rcx*4]") in ops:
            stride = 20
        else:
            require(("shl", "rcx, 5") in ops, "full-word stride")
            stride = 32
        pairs[q] = dict(slot=slot, helper=helper, reserve=p.got[slot], width=stride)
    require(len(pairs) == 3, "three array pairs")
    facts["pairs"] = pairs
    vector, = vectors
    return pairs, vector


def ordered(p, v, facts):
    options = peers(p, "indexmap-hash-calls")
    siblings = peers(p, "indexmap-sibling")
    site, = Q["H"]["outside"](p, {v})
    hash_fn, = [d for j, d in p.inspect(site[1])[0] if d in options]
    calls = Q["H"]["outside"](p, set(siblings))
    facts["ordered"] = dict(site=site, hash=hash_fn, siblings=calls)
    return {32: [hash_fn], 68: sorted(siblings)}


def regex(p, v, facts):
    linked = peers(p, "indexmap-vendor-adjacent")
    key, = [d for d in linked if linked[d]["length"] == 391]
    uses = Q["H"]["outside"](p, {key})
    reserve, = set(fn for _, fn, _ in uses)
    slot = p.slot_for(reserve)
    require(len(uses) == 2 and p.frames[reserve]-reserve == 1312, "unique resize caller")
    site, = Q["H"]["outside"](p, {v})
    (other, hint), = [(dst, p.inspect(dst)[0][0][1]) for j, dst in p.inspect(site[1])[0]
                      if dst != v and dst not in p.rows and len(p.inspect(dst)[0]) == 1]
    (_, writer), = p.inspect(hint)[0]
    require(p.frames[writer]-writer == 471, "neighboring writer")
    calls = Q["H"]["outside"](p, {writer})
    candidates = []
    for fn in sorted({q for _, q, _ in calls}):
        if 320 <= p.frames[fn]-fn <= 410 and [d for j, d in p.inspect(fn)[0]] == [writer, writer]:
            candidates.append(fn)
    selected = min(candidates, key=lambda q: abs(q-hint))
    facts["regex"] = dict(hash=key, reserve=reserve, uses=uses, site=site, adjacent_insert=other,
                          adjacent_hash=hint, writer=writer, candidates=candidates)
    return selected, slot


def trial(v, code, refs, proposals, expected):
    records = []
    for plan in proposals:
        data = bytearray(code)
        require(set(plan) == {j for j, _, _, _ in refs}, "all fields planned")
        for j, _, a, _ in refs:
            struct.pack_into("<i", data, j, plan[j]-v-j+a)
        records.append(dict(plan=plan, sha256=digest(data)))
    selected, = [attempt["plan"] for attempt in records if attempt["sha256"] == expected]
    return selected, records


def candidates(p, v, obj, code, refs, selected, pairs, vector, facts):
    fixed = {j: f["destination"] for j, f in selected.items()}
    helpers = facts["helpers"][v] = {}
    for j, k, a, s in refs:
        if j in fixed:
            continue
        x, y = p.resolve(obj, s)
        sec = x.get_section(y["st_shndx"])
        if sec.name == ".rodata.cst16":
            start = y["st_value"]
            raw = sec.data()[start:start+16]
            addr, values = vector
            require(raw.hex() == values and raw == p.ro[addr-p.base:addr-p.base+16] and a == -5, "group vector")
            fixed[j] = addr
            continue
        raw = sec.data()
        opts = J["compatible"](p, raw, [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
        helpers[j] = dict(size=len(raw), sha256=digest(raw), candidates=opts, section=T["report_name"](sec.name))
        if len(code) == 425 and k == 4:
            fixed[j], = opts
        if "drop_slow" in s.name:
            fn, = opts
            fixed[j] = p.slot_for(fn)
    n = len(code)
    if n == 669:
        h, slot = regex(p, v, facts)
        return [fixed | {52: h, 587: slot}]
    if n == 87:
        options = ordered(p, v, facts)
        return [{32: h, 68: core} for h in options[32] for core in options[68]]
    ins = [(i.mnemonic, i.op_str) for i in p.md.disasm(code, 0)]
    if n == 425:
        require(("shl", "rcx, 5") in ins, "32-byte insert")
        return [fixed | {390: d["slot"]} for d in pairs.values() if d["width"] == 32]
    if n in (113, 115):
        require(("movups", "xmm0, xmmword ptr [rsi]") in ins, "one full load")
        width = 20 if ("mov", "eax, dword ptr [rsi + 0x10]") in ins else 32
        require(width == 20 or ("movups", "xmm1, xmmword ptr [rsi + 0x10]") in ins, "second full load")
    else:
        width, = [w for w in (20, 32) if ("add", f"r12, {w:#x}") in ins]
    ins_offset, = [j for j, k, a, s in refs if j not in fixed and k == 4]
    slot_offset, = [j for j, k, a, s in refs if j not in fixed and k == 9]
    return [fixed | {ins_offset: q, slot_offset: d["slot"]} for q, d in pairs.items() if d["width"] == width]


def compare(args):
    p = S["Placement"](args.build)
    programs, facts, prior = B["prepare"](p, args, LENGTHS)
    p.excluded = set(p.rows)
    K["U"]["U"]["outside"](p)
    facts.update(peers=PEERS, trials={}, helpers={})
    pairs, vector = arrays(p, facts)
    controls, compiled, predicted = set(), {}, {}
    for lane, units in sorted(programs.items()):
        for w, _, _ in units:
            if w["end"]-w["start"] == 87:
                facts["identical"] = w["candidate_symbols"]
                require(len(facts["identical"]) == 27, "all interchangeable symbols")
        for v, group, selected in B["members"](p, args, lane, units, facts, prior):
            obj, t, code, refs = group
            compiled[digest(code)] = group
            plans = candidates(p, v, obj, code, refs, selected, pairs, vector, facts)
            plan, attempts = trial(v, code, refs, plans, p.rows[v]["target_body_sha256"])
            facts["trials"][v] = attempts
            links = []
            for ref in refs:
                j, k, a, s = ref
                if j in selected:
                    f = selected[j]
                else:
                    role = {2: "vector", 4: "callee", 9: "GOT"}[k]
                    f = F["field"](ref, role, plan[j], facts["helpers"][v].get(j, vector))
                    opts = {r[j] for r in plans}
                    f["basis"] = "whole-body trial" if len(opts) > 1 else "outside"
                    if k == 4:
                        opts.update(pairs)
                        opts.update(f["support"]["candidates"])
                    if k == 9:
                        opts.update(d["slot"] for d in pairs.values())
                    controls.update((v, j, q) for q in opts if q != f["destination"])
                links.append(f)
            predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
