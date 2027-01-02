"""Place Wave 12 balancing, iteration, bulk creation and insertion bodies."""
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
FAMILIES = ("bulk_push", "bulk_steal_left", "bulk_steal_right", "merge_tracking_child_edge", "insert_entry")
METHODS = ("6insert17h", "9bulk_push17h", "14remove_leaf_kv17h", "bulk_steal_right", "4next17h",
           "27bulk_build_from_sorted_iter")


def related(p, groups, facts):
    families = {}
    for method in FAMILIES:
        known = {q for q, r in p.reg.items() if method in r["label"] and q not in groups}
        for q in known:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) ==
                    r["target_body_sha256"], "registered outside helper")
        # An internal edge is proposed only from a previously verified compiler
        # section in the same census and its independently established FDE.
        internal = {v for v in groups if method in facts["sources"][v]["original_symbol"]}
        families[method] = known | internal
    facts["families"] = {k: sorted(v) for k, v in families.items()}
    return families


def domains(p, v, group, families, table):
    obj, t, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")
        family = next((part for part in FAMILIES if part in name), None)
        if family:
            require(k == 4, "direct helper")
            candidates = sorted(families[family], key=lambda q: (abs(q-v), q))
            role, proof = "callee", dict(family=family)
        else:
            candidates, role, proof = J["options"](p, obj, ref, table)
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options")
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


def bulk_aliases(p, groups, rows):
    # The caller template has two RELA variants with distinct direct helpers.
    v = next(q for q in groups if "27bulk_build_from_sorted_iter" in rows[q]["source_symbol"])
    code, refs = groups[v][2:]

    def shape(refs):
        return [(j, k, a, "bulk_push" if "9bulk_push" in s.name else s.name) for j, k, a, s in refs]

    aliases = {}
    for name, (obj, t) in p.symbols.items():
        if "27bulk_build_from_sorted_iter" not in name or t["st_info"]["type"] != "STT_FUNC":
            continue
        if obj.get_section(t["st_shndx"]).data() != code:
            continue
        group, hits = G["section"](p, obj, t)
        require(v in hits and shape(group[3]) == shape(refs), "complete bulk builder variant")
        helper, = [s.name for j, k, a, s in group[3] if k == 4 and "9bulk_push" in s.name]
        aliases[helper] = dict(caller=name, member=obj.filename, sha256=digest(code), hits=hits)
    require(len(aliases) == 2, "two distinct bulk builder variants")
    return aliases


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], nearest_exact=[], internal=[], fixed_only=[])
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    rows, raw = C["census"](p, args, facts, lambda r: r["family"] == "btree" and
        any(key in r["source_symbol"] for key in METHODS) and r["start"] not in (0x35b4b90, 0x4d1ba20))
    require(len(rows) == 20, "remaining Wave 12 methods")
    files = sorted(f for f in sorted(args.build.glob("hl_w12_coll_bin-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w12_", "core-", "std-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    groups, compiled, predicted, controls = {}, {}, {}, set()
    for v, r in rows.items():
        key = r["source_body_sha256"]
        group, hits = K["section"](p, r["source_symbol"], key)
        C["register"](p, facts, r, raw, group, hits)
        groups[v] = compiled[key] = group
    C["corroborate"](p, args.prior / C["PEER"], C["PRIOR"], facts, compiled, 10)
    aliases = bulk_aliases(p, groups, rows)
    facts["bulk_aliases"] = aliases
    families = related(p, groups, facts)
    plans = {v: domains(p, v, g, families, table) for v, g in groups.items()}
    for v in sorted(groups, key=lambda q: ("bulk_push" not in rows[q]["source_symbol"] and
                                          "bulk_steal_right" not in rows[q]["source_symbol"], q)):
        group = groups[v]
        common, choices, fields, labels, support = plans[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["nearest_exact"]).append(v)
        facts["trials"][v] = dict(log, ordered=choices)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            if k == 4 and q in groups:
                require(q in predicted, "previously linked helper")
                callee = rows[q]["source_symbol"]
                caller = rows[v]["source_symbol"]
                if name != callee:
                    require("9bulk_push" in name and name in aliases and callee in aliases and
                            v in aliases[callee]["hits"] and aliases[callee]["sha256"] == digest(group[2]),
                            "alternate compiler member for internal edge")
                    caller = aliases[callee]["caller"]
                facts["internal"].append(dict(caller=v, offset=j, target=q, reference=name,
                                              callee=callee, compatible_caller=caller))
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
