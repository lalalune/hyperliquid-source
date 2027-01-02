"""Rebuild the registered Wave 12 Vec conversions and Write::write_all body."""
import argparse
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


def family(name):
    if "do_reserve_and_handle" in name:
        return "reserve"
    if "IntoIter" in name:
        return "iterator"
    if "drop_in_place" in name:
        return "cleanup"
    return None


def domains(p, rows, facts, fixed):
    protected = set(rows)
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}

    def outside(q):
        require(q not in protected, "held-out conversion")
        return read(p.text, q, p.frames[q]-q)

    def members(include):
        result = {q for q, r in p.reg.items() if q not in protected and include(r["label"])}
        for q in result:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(outside(q)) == r["target_body_sha256"],
                    "registered helper")
        return result

    def release(q):
        for i in p.md.disasm(outside(q), q):
            if i.mnemonic in ("call", "jmp") and i.size == 6 and i.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                slot = i.address+6+int.from_bytes(i.bytes[2:], "little", signed=True)
                if slot == fixed["_rjem_sdallocx"]:
                    return i.address
        return None

    pools = {
        "reserve": members(lambda s: "do_reserve_and_handle" in s),
        "iterator": members(lambda s: "vec" in s.lower() and "IntoIter" in s and "drop" in s),
        "cleanup": members(lambda s: "vec" in s.lower() and "drop_in_place" in s),
    }
    neighbors = {k: {} for k in pools}
    for label, width in (("iterator", 8), ("cleanup", 5)):
        sites = pools[label]
        near = {order[i] for s in sites for i in range(max(0, rank[s]-16), min(len(order), rank[s]+17))}
        heads = {outside(s)[:width] for s in sites}
        for q in sorted(near - sites - protected):
            if 64 <= p.frames[q]-q <= 512 and outside(q)[:width] in heads:
                pos = release(q)
                if pos is not None:
                    neighbors[label][q] = pos
    facts.update(registered={k: sorted(v) for k, v in pools.items()}, neighbors=neighbors)
    return pools, neighbors


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    anchor = args.prior / I["FIELDS"] / "rebuild.py"
    require(digest(anchor.read_bytes()) == I["FIELD_HASHES"]["rebuild.py"], "runtime anchor logic")
    A = runpy.run_path(str(anchor))
    fixed, proof, *_ = A["anchors"](A["S"]["NODE"].read_bytes(), args.build.resolve(), "gcc")
    fixed.update({s: p.imports[s] for s in ("memcpy", "memmove")})
    facts.update(fixed=fixed, anchors=proof, finite_only=[], nearest_exact=[], helpers={})
    rows, raw = C["census"](p, args, facts, lambda r: r["family"] == "vec")
    require(len(rows) == 214 and 0x5ca8b10 in rows, "Wave 12 Vec cohort")
    pools, extra = domains(p, rows, facts, fixed)
    files = sorted(f for f in sorted(args.build.glob("hl_w12_coll_bin-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w12_", "core-", "std-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    compiled, predicted, controls, plan = {}, {}, set(), {}
    for v, r in rows.items():
        group, hits = G["section"](p, *p.symbols[r["source_symbol"]])
        C["register"](p, facts, r, raw, group, hits)
        obj, t, code, refs = group
        compiled[digest(code)] = group
        fields, common, choices = [], {}, {}
        for j, k, a, s in refs:
            name = s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")
            fields.append((j, k, a, name))
            label = family(name)
            if label:
                require(k == 4, "direct helper")
                options = pools[label] | set(extra[label])
                choices[name] = sorted(options, key=lambda q: (q not in pools[label], abs(q-v), q))
            else:
                require(k == (4 if name == "_Unwind_Resume" else 9), "external role")
                common[name] = fixed[name]
        plan[v] = group, fields, common, choices
    C["corroborate"](p, args.prior / C["PEER"], C["PRIOR"], facts, compiled, 165)
    for v, (group, fields, common, choices) in plan.items():
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        (facts["finite_only"] if log["baseline_bits"] else facts["nearest_exact"]).append(v)
        facts["trials"][v] = log
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            if name in common:
                q = common[name]
                link = F["field"](ref, "GOT" if k == 9 else "import", q, name)
            else:
                label = family(name)
                q = chosen[name]
                require(q in p.frames and q not in rows, "outside helper")
                facts["helpers"][q] = dict(end=p.frames[q], sha256=digest(read(p.text, q, p.frames[q]-q)))
                link = F["field"](ref, "callee", q, name)
                link.update(origin="registered" if q in pools[label] else "neighbor", family=label,
                            basis="nearest" if not log["baseline_bits"] else "whole-body trial")
                controls.add((v, j, next(dst for dst in choices[name] if dst != q)))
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
