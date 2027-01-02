"""Resolve the 32-byte IndexMap bucket insertion and its companion reservation."""
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-insert-pairs-link/rebuild.py"))
I, P, V, Z, S, T, F, digest, fields, read, require = (
    Q[k] for k in ("I", "P", "V", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
PAIR = "8e49d18dbf6cdb95da6be1f650cd4f93d6144f2e72d8305652bb9667d6c2a88d"


def cohort(p, args):
    siblings = Q["sources"](p, args)
    ins, = [v for v in p.rows if p.frames[v] - v == 913]
    reg = json.loads(args.registry.read_bytes())["windows"]
    reserve, = [row for row in reg if row["id"].startswith("node115-w13-mono-") and
                "IndexMapCore" in row["label"] and "7reserve17h" in row["label"]]
    rv = reserve["start"]
    require(reserve["end"] == p.frames[rv] == rv+370, "reserve FDE")
    p.rows[rv] = dict(reserve, alternate_id=reserve["id"])
    p.excluded.add(rv)
    # Reconstruct the outside order and descriptor components with both
    # reserve and insertion bodies removed. The layout is a cross-check.
    index, sets, tables = I["clusters"](p, siblings)
    del p.rows[rv]
    _, held, order, runs = Q["choose"](p, siblings, index, sets)
    p.rows[rv] = dict(reserve, alternate_id=reserve["id"])
    require(ins in held and digest((Q["PACKET"] / "linked-comparison.json").read_bytes()) == PAIR, "held-out insertion")
    first, _, last = sorted(runs, key=lambda k: runs[k][0]["va"])
    slot, = set(order.values()) - {e["pair"][1][1] for e in runs[last]}
    require(slot == order[ins] and runs[first][0]["va"] < ins < runs[first][-1]["va"] < rv, "missing rehash slot")
    cluster = runs[first][0]["cluster"]
    return ins, rv, first, slot, tables, cluster


def sources(p, args, measured):
    windows = json.loads((Q["W13"] / "census.json").read_bytes())["windows"]
    archive = (Q["W13"] / "bodies.bin").read_bytes()
    layouts = {}
    for v in measured:
        row = p.rows[v]
        w = windows[row["relocations"]["pointer"][1]]
        key = row["source"]["body_sha256"]
        offset = row["source"]["offset"]
        require(w["id"] == row["id"] and key == w["source_body_sha256"] == digest(archive[offset:offset+w["bytes"]])
                and w["target_body_sha256"] == row["target_body_sha256"], "original sources")
        layouts[key] = [(r["offset"], r["type"], r["addend"], r["width"]) for r in w["relocations"]]
    prefixes = {f.name.split(".")[0] for f in sorted(args.deps.glob("hl_w20_vd_bin-*.hl_w20_vd_lib-*.rcgu.o"))
                if V["CORE"] in f.read_bytes()}
    prefix, = prefixes
    files = sorted(f for f in sorted(args.deps.glob(prefix + ".*.rcgu.o")) if
                   f.name.split(".")[1].startswith(("hl_w20_vd_lib", "hl_w20_vd_bin", "core-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    candidates = {}
    for name, (obj, t) in sorted(p.symbols.items()):
        if "IndexMapCore" not in name or t["st_info"]["type"] != "STT_FUNC":
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        key = digest(raw)
        if key not in layouts:
            continue
        refs = fields(obj, t)
        require(not t["st_value"] and t["st_size"] == len(raw) and
                [(j, k, a, 4) for j, k, a, s in refs] == layouts[key] and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "complete layout")
        rehash = []
        for j, k, a, s in refs:
            if k == 9:
                owner, helper = p.resolve(obj, s)
                section = owner.get_section(helper["st_shndx"])
                if "reserve_rehash" in section.name:
                    rehash.append(section.name)
        role, = rehash
        candidates.setdefault(key, []).append((obj, t, raw, refs, role))
    a, b = [p.rows[v]["source"]["body_sha256"] for v in measured]
    insertion, = candidates[a]
    reservation, = [item for item in candidates[b] if item[4] == insertion[4]]
    require(insertion[4], "shared rehash symbol")
    return {a: insertion[:4], b: reservation[:4]}


def support(p, measured, slot):
    ins, rv = measured
    masked = {v: dict(end=p.frames[v]) for v in p.excluded}
    _, direct, ind = S["external_refs"](p.text, masked, {ins, rv})
    from bisect import bisect_right
    def owner(q):
        v = p.frames_sorted[bisect_right(p.frames_sorted, q)-1]
        require(v not in p.excluded and q+5 <= p.frames[v], "disjoint witness")
        return v
    users = {}
    for v, refs in direct.items():
        for q in refs:
            fn = owner(q)
            if (q-fn, v) in p.inspect(fn)[0]:
                users.setdefault(v, []).append((fn, q))
    (parent, ri), = users[rv]
    (parent2, ii), = users[ins]
    require(parent == parent2 and ri < ii, "shared enclosing FDE")
    disasm = P["G"]["N"]["disassemble"]
    _, ops = disasm(p, parent)
    require(ops[ri-3] == ops[ii-6] == ("mov", "rdi, r15") and
            ops[ii+5] == ("add", "rbp, 0x14"), "same map and 20-byte elements")
    # A second loop inlines the reservation and the non-core part of insertion.
    other = {}
    for q in ind[slot]:
        fn = owner(q)
        direct, indirect, _, info = p.inspect(fn)
        if (q-fn, slot) in indirect:
            other[fn] = (q, direct, indirect)
    require(len(other) == 2, "both outside paths")
    outer, = [fn for fn in other if any(d in other for j, d in other[fn][1])]
    inner, = set(other) - {outer}
    call, = [outer+j for j, d in other[outer][1] if d == inner]
    _, ops = disasm(p, outer)
    require(ops[call+5] == ("add", "rbp, 0x14") and
            (slot-8) in [d for _, d in other[inner][2]], "outside stride and adjacent pair")
    _, ops = disasm(p, inner)
    require(list(ops.values()).count(("mov", "r8d, 0x20")) == 2, "two 32-byte size arguments")
    helper = p.got[slot]
    raw = read(p.text, helper, p.frames[helper]-helper)
    require(len(raw) == 1954, "separate rehash specialization")
    return dict(parent=parent, reserve=ri, insert=ii, outer=outer, inner=inner, site=call,
                indirect=[other[outer][0], other[inner][0]], rehash=helper, length=len(raw), sha256=digest(raw))

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins, rv, group, slot, tables, cluster = cohort(p, args)
    compiled = sources(p, args, (ins, rv))
    proof = support(p, (ins, rv), slot)
    predicted, alternatives = {}, []
    roles = dict(zip((Q["TRY"], Q["RESERVE"]), group, strict=True))
    roles[Q["GROW"]] = slot - 8
    for v in (ins, rv):
        obj, t, raw, refs = compiled[p.rows[v]["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, addend, s = ref
            owner, helper = p.resolve(obj, s)
            section = owner.get_section(helper["st_shndx"])
            names = [r for r in (*roles, Q["REHASH"], "11finish_grow", "raw_vec12handle_error") if r in section.name]
            opts = set()
            if not names:
                field = V["link"](p, obj, ref, tables[cluster], None, {})
                if field["role"] == "location":
                    key = V["key_for"](p, obj, s)
                    opts.update(t[key] for t in tables.values() if key in t)
            else:
                name, = names
                details = dict(source=digest(section.data()), source_bytes=len(section.data()))
                if name == Q["REHASH"]:
                    require(k == 9 and len(section.data()) == 1953, "reference specialization")
                    details.update(caller_evidence=proof, same_shape=False)
                    dest = slot
                    opts.update(pos for pos, d in p.got.items() if d in p.frames and p.frames[d]-d in (1953, 1969))
                else:
                    hits = p.function(obj, s)[2]
                    opts.update(hits if k == 4 else [pos for pos, d in p.got.items() if d in hits])
                    if name == "11finish_grow":
                        neighbors = []
                        for u in p.frames_sorted:
                            if u in p.excluded or abs(u-v) > 8192:
                                continue
                            sites = [(u+q, d) for q, d in p.inspect(u)[0] if d in hits]
                            if len(sites) == 2:
                                neighbors.append((u, sites))
                        near = sorted(neighbors, key=lambda x: abs(x[0] - v))[:3]
                        dest, = {d for u, sites in near for q, d in sites}
                        require(len(near) == 3, "three nearest double growth callers")
                        details.update(nearest=near)
                    elif name in roles:
                        dest = roles[name]
                    else:
                        dest, = opts
                    require(dest in opts, "helper candidate")
                field = F["field"](ref, name, dest, details)
            alternatives.extend((v, j, addend, d) for d in sorted(opts - {field["destination"]}))
            links.append(field)
        predicted[v] = links, []
    # Score after the transfer and descriptor predictions are fixed.
    controls = []
    for v, j, a, d in alternatives:
        encoded = struct.pack("<i", d+a-j-v)
        require(encoded != read(p.text, v+j, 4), "alternate helper")
        controls.append(dict(va=v, offset=j, other=d, encoded=encoded.hex()))
    for v in predicted:
        source = compiled[p.rows[v]["source"]["body_sha256"]][2]
        native = read(p.text, v, p.frames[v]-v)
        p.rows[v]["original_equal"] = sum(a == b for a, b in zip(source, native, strict=True))
    inputs = dict(baseline_sha256=P["REGISTRY"], census=Q["CENSUS"], lock=V["LOCK"], prior=PAIR,
                  group=group, cluster=cluster, support=proof, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    require(len(result["linked-code.bin"]) == 1283, "full reserve and insertion")
    for rec in json.loads(result["linked-comparison.json"])["records"]:
        v = int(rec["id"].rsplit("-", 1)[1], 16)
        raw = bytearray(result["linked-code.bin"][rec["offset"]:rec["offset"]+rec["length"]])
        target = read(p.text, v, p.frames[v] - v)
        require(raw == target, "all bytes")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != target, "single-bit corruption")
            raw[i] ^= 1
    print(S["TARGET"], "2 FDEs, 1283 bytes,", len(controls), "alternates and 1283 bit flips rejected")
    return result

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
