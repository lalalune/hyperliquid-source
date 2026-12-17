"""Resolve Wave 20 A cleanup methods from matching compiler callees and ELF imports."""
import argparse
import runpy
from pathlib import Path

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-maps-link/rebuild.py"))
I, M, G, F, S, J, PEER, PRIOR, digest, read, require = (
    A[k] for k in ("I", "M", "G", "F", "S", "J", "PEER", "PRIOR", "digest", "read", "require")
)

SITES = {
    0x1425640, 0x146a1a0, 0x146baa0, 0x146bb90, 0x146cf90, 0x146e390, 0x1471770, 0x14c4a90,
    0x14c4f20, 0x14c55a0, 0x14c9e80, 0x14d5e20, 0x150c4d0, 0x152a230, 0x152a300, 0x152a650,
    0x152bfa0, 0x152c420, 0x152c820, 0x152c920, 0x1538ec0, 0x1539500, 0x154f000, 0x15501f0,
    0x156aac0, 0x15aa710, 0x15ab270, 0x15ac5f0, 0x15ada80, 0x15b9730, 0x15baf60, 0x15bb900,
    0x15bc050, 0x15befa0, 0x15d8dc0, 0x15d9790, 0x15dc7c0, 0x15ee000, 0x15ee250, 0x15eed30,
    0x15efa40, 0x15f5c00, 0x1619a90, 0x1619c80, 0x16b6a80, 0x16cd580, 0x16cf660, 0x16dc0f0,
    0x16dc5e0, 0x16e06c0, 0x1703e70, 0x1719090, 0x1719d50, 0x174f130, 0x1789a10, 0x179b020,
    0x17b0550, 0x1d97c00, 0x1daff90, 0x22fe810, 0x23106c0, 0x2311260, 0x24ac2a0, 0x29e4e80,
    0x29e8530, 0x29ef000, 0x29ef970, 0x29f0370, 0x29f0690, 0x29f1610, 0x29f3aa0, 0x2a98570,
    0x2a99220, 0x2a9bad0, 0x2aa7290, 0x2aa8490, 0x2aaf970, 0x2abb350, 0x2abe7b0, 0x2abfdf0,
    0x2ac0920, 0x2ac39e0, 0x2c95bb0, 0x2c9ebe0, 0x2dd8060, 0x2dfdda0, 0x2e00fb0, 0x2e028d0,
    0x2e59650, 0x2e68ed0, 0x2e69210, 0x2e6f5f0, 0x2e6f8d0, 0x2e6f9a0, 0x2e6fa60, 0x2e71c00,
    0x2e75730, 0x2e76240, 0x2e87750, 0x2e895b0, 0x2e8b940, 0x2e8d5f0, 0x2e8ef20, 0x2e8f480,
    0x2e8f5a0, 0x2e8f7a0, 0x2ea8a40, 0x2ea8aa0, 0x2ea8b20, 0x2ea8de0, 0x2ea8e60, 0x2f1d790,
}
EXTERNAL = ("close", "SSL_CTX_free", "SSL_free", "BIO_meth_free")


def plans(p, group, table):
    obj, t, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        if name in EXTERNAL:
            require(k == 9 and a == -4, "external GOT field")
            candidates, role, proof = [p.imports[name]], "import", name
        else:
            candidates, role, proof = J["options"](p, obj, ref, table)
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options " + name)
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[], duplicates={}, harnesses={})
    for name in ("memcmp", *EXTERNAL):
        M["U"]["Q"]["global_slot"](p, name)
    facts["global_slots"] = {name: p.imports[name] for name in EXTERNAL}
    table = J["locations"](p)
    rows, raw = A["census"](p, args, facts, lambda r: r["start"] in SITES, 112)
    require(rows.keys() == SITES, "all selected sites")
    compiled, predicted, controls = {}, {}, set()
    groups, by_site = {}, {}
    for h in sorted({r["harness"] for r in rows.values()}):
        subset = {v: r for v, r in rows.items() if r["harness"] == h}
        facts["harnesses"][h] = len(subset)
        current = A["sections"](p, args.build / h, subset, raw, facts, compiled)
        groups.update(current)
        for v, group in current.items():
            by_site[v] = plans(p, group, table)
    require(rows.keys() == groups.keys(), "all harness sections")
    A["corroborate"](p, args.prior / PEER, PRIOR, facts, compiled, 34)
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
                                              callee=rows[dest]["source_symbol"]))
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
