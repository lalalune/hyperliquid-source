"""Rebuild the remaining Wave 20 sysroot-mono FDEs and their reference pools."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


K = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-clone-link/rebuild.py"))
J = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sequences-link/rebuild.py"))
W20 = C["C"]["W20"]
STAMPS = C["C"]["STAMPS"][W20]
FAMILIES = ("insert_recursing", "drop_in_place", "5drift4sort", "9quicksort")


def census(p, args, facts):
    path = args.prior / W20
    listing, raw = [(path / n).read_bytes() for n in ("windows.json", "bodies.bin")]
    require((digest(listing), digest(raw)) == STAMPS, "Wave 20 census")
    data = json.loads(listing)
    require(data["target_binary"]["sha256"] == S["TARGET"], "target digest")
    templates = {r["start"]: r for r in data["windows"]}
    rows = {}
    for r in data["records"]:
        v = r["start"]
        if v in (0x1ca8e10, 0x4c7e0d0):
            continue
        reg, src = p.reg.get(v), templates[v]
        if reg is None or reg["id"] != src["id"] or reg["target_body_sha256"] == reg["source"]["body_sha256"]:
            facts["excluded"].append(v)
            continue
        require(reg["id"] == f"node115-w20-sysroot-mono-{v:x}" and
                reg["target_body_sha256"] == src["target_body_sha256"] and reg["end"] == p.frames[v] == r["end"]
                and reg["dependency"] == r["dependency"] and r["build"] == "cg16" and
                reg["source"]["offset"] == r["source_offset"] and
                reg["source"]["body_sha256"] == r["source_body_sha256"] and
                reg["source"]["path"].endswith(W20 + "/bodies.bin"), "registered original template")
        rows[v] = r
    require(len(rows) == 179, "Wave 20 cohort")
    facts.update(inputs={W20: STAMPS}, excluded_splits=[0x1ca8e10, 0x4c7e0d0])
    return rows, raw


def families(p):
    result = {}
    for name in FAMILIES:
        sites = {q for q, r in p.reg.items() if name in r["label"]}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "family body")
        result[name] = sorted(sites)
    return result


def plans(p, v, group, table, families):
    obj, _, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        family = next((key for key in FAMILIES if key in name), None)
        try:
            candidates, role, proof = J["options"](p, obj, ref, table)
        except ValueError as error:
            require(str(error) == "compiler callee" and family and k in (4, 9), "missing compatible compiler match")
            x, y = p.resolve(obj, s)
            helper = x.get_section(y["st_shndx"]).data()
            candidates, role = [], "callee" if k == 4 else "GOT"
            proof = dict(candidates=[], compiler=digest(helper), size=len(helper))
        if family:
            require(k in (4, 9), "external call")
            registered = set(families[family])
            if k == 9:
                registered = {slot for slot, q in p.got.items() if q in registered}
            proof = dict(family=family, compiler_proof=proof, compiler_candidates=list(candidates))
            candidates = list(candidates) + sorted(registered - set(candidates),
                key=lambda q: (abs((p.got[q] if k == 9 else q)-v), q))
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options " + name)
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[])
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    rows, raw = census(p, args, facts)
    deps = args.build / "cg16/x86_64-unknown-linux-gnu/release/deps"
    files = sorted(f for f in sorted(deps.glob("hl_w20_sm_bin-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_", "core-", "std-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    compiled, predicted, controls, groups = {}, {}, set(), {}
    for v, r in rows.items():
        key = r["source_body_sha256"]
        group, hits = K["section"](p, r["symbol"], key)
        n, i = r["end"]-v, r["source_offset"]
        require(v in hits and group[2] == raw[i:i+n] and
                [(f["offset"], f["kind"], f["addend"], f["width"]) for f in r["relocations"]] ==
                [(j, k, a, 4) for j, k, a, s in group[3]], "complete section and relocation table")
        G["register"](p, v, group, facts)
        require(p.rows[v]["original_equal"] == r["raw_equal_bytes"], "prior count")
        facts["sources"][v].update(original_offset=i, original_symbol=r["symbol"], candidates=hits)
        groups[v] = compiled[key] = group
    facts["families"] = families(p)
    by_site = {v: plans(p, v, group, table, facts["families"]) for v, group in groups.items()}
    for v, group in groups.items():
        common, choices, fields, labels, support = by_site[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = dict(log, ordered=choices)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            dest = p.got.get(q) if k == 9 else q
            if dest in groups:
                origin = support[name].get("compiler_proof", support[name])
                require(origin["compiler"] == rows[dest]["source_body_sha256"] and
                        origin["size"] == len(groups[dest][2]), "internal compiler equivalence")
                facts["internal"].append(dict(caller=v, offset=j, target=dest, reference=name,
                                              callee=rows[dest]["symbol"]))
            proof = support[name]
            if isinstance(proof, dict) and "compiler_candidates" in proof and q not in proof["compiler_candidates"]:
                facts["extended"].append(dict(caller=v, offset=j, destination=q, function=dest,
                                              family=proof["family"], registered=p.reg[dest]["id"]))
            link = F["field"](ref, labels[name], q, support[name])
            if name in choices:
                link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    return G["finish"](p, compiled, predicted, facts, controls)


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
