"""Check the boxed Hyper Extra cleanup methods reached from Body."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-hyper-body-link/rebuild.py"))
I, M, G, F, S, J, A, T, digest, read, require = (
    U[k] for k in ("I", "M", "G", "F", "S", "J", "A", "T", "digest", "read", "require")
)


def methods(p, root, group):
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    results = {}
    required = set()
    for j, k, a, s in group[3]:
        if j != 465:
            continue
        x, y, hits = p.function(group[0], s)
        method, sites = G["section"](p, x, y)
        require(hits == sites, "sibling FDEs")
        results[j] = (method, hits)
        for _, _, _, t in method[3]:
            if not isinstance(t["st_shndx"], int) and t.name not in p.symbols and t.name not in p.imports:
                required.add(t.name)
    if required:
        for path in sorted(root.glob("**/deps/*.rcgu.o")):
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF") or not any(n.encode() in data for n in required):
                continue
            obj = ELFFile(BytesIO(data))
            obj.filename = path.name
            for t in obj.get_section_by_name(".symtab").iter_symbols():
                if isinstance(t["st_shndx"], int) and t.name in required:
                    p.symbols[t.name] = obj, t
    return results


def bindings(p, group, table):
    obj, _, _, refs = group
    fields, common, choices, labels, proof = [], {}, {}, {}, {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        pool, role, why = J["options"](p, obj, ref, table)
        if "9drop_slow" in name:
            require(role == "GOT" and len(pool) == 2, "both compiler-compatible slots")
        fields.append((j, k, a, name))
        labels[name], proof[name] = role, why
        if len(pool) == 1:
            require(common.setdefault(name, pool[0]) == pool[0], "single binding")
        else:
            require(pool and choices.setdefault(name, pool) == pool, "complete consistent options")
    return common, choices, fields, labels, proof


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    h = U["PRIMARY"]
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], aliases={}, matches={},
                 inputs={h: U["FILES"][h]}, groups={})
    for name, value in U["FILES"][h].items():
        path = args.prior / A["W20"] / "harness" / h / name
        require(digest(path.read_bytes()) == value, "compiler probe source")
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    outer, _ = U["members"](p, args.build / h, U["BODY"], facts)
    members = methods(p, args.build / h, outer)
    require(set(members) == {465}, "one Extra destructor")
    claims, docs = U["ownership"](args, members, facts, {0x174fe20})
    compiled, controls, predicted = {}, set(), {}
    for key, (group, sites) in members.items():
        require("body..body..Extra" in group[1].name and len(sites) == 21, "compiler helper cohort")
        facts["groups"][key] = sites
        compiled[digest(group[2])] = group
        for v in sites:
            uid = claims[v]["id"] if v in claims else f"node115-hyper-receiver-drop-{v:x}"
            G["register"](p, v, group, facts, identifier=uid, dependency=None if v in claims else "rust-core")
    for group, sites in members.values():
        common, choices, fields, labels, support = bindings(p, group, table)
        for v in sites:
            chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
            if not choices:
                facts["fixed_only"].append(v)
            else:
                (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
            facts["trials"][v] = dict(log, ordered=choices)
            links = []
            for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
                q = chosen[name] if name in chosen else common[name]
                link = F["field"](ref, labels[name], q, support[name])
                if name in choices:
                    link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                    controls.add((v, j, next(t for t in choices[name] if t != q)))
                controls.add((v, j, q+8))
                links.append(link)
            predicted[v] = links, []
    return U["confirm_owners"](G["finish"](p, compiled, predicted, facts, controls), claims, docs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
