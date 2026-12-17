"""Reconstruct the remaining Wave 20 B Option and Vec debug formatters."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-deque-link/rebuild.py"))
I, J, M, G, S, F, digest, read, require = (
    W[k] for k in ("I", "J", "M", "G", "S", "F", "digest", "read", "require")
)


def methods(p, protected, facts):
    sites = {q for q, r in p.reg.items() if ("debug" in r["label"].lower() or
             "ref_fmt" in r["label"]) and q not in protected}
    for q in sites:
        row = p.reg[q]
        require(p.frames[q] == row["end"] and digest(read(p.text, q, row["end"]-q)) ==
                row["target_body_sha256"], "registered formatter")
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}
    heads = {read(p.text, q, 6) for q in sites if p.frames[q]-q >= 6}
    adjacent = {order[i] for q in sites for i in range(max(0, rank[q]-16), min(len(order), rank[q]+17))}
    nearby = {q for q in adjacent-sites-protected if 16 <= p.frames[q]-q <= 512 and read(p.text, q, 6) in heads}
    facts.update(registered=sorted(sites), nearby=sorted(nearby))
    return sites | nearby


def literal(p, sec, y, facts):
    offset, size = y["st_value"], y["st_size"]
    raw = sec.data()[offset:offset+size]
    require(len(raw) == size and raw in (b"None", b"Some", b"(", b"(\n", b",\n", b")", b"[", b"]"),
            "complete formatter literal")
    key = raw.hex()
    locations = []
    i = p.ro.find(raw)
    while i >= 0:
        locations.append(p.base+i)
        i = p.ro.find(raw, i+1)
    require(locations, "literal locations")
    facts["literals"][key] = len(locations)
    return locations, "literal", dict(hex=key, size=size, section=sec.name, offset=offset)


def vtable(p, obj, sec, facts):
    raw = sec.data()
    key = len(raw)
    require(key in (32, 48) and raw == struct.pack("<QQQ", 0, key-24, 8) + bytes(key-24),
            "formatter vtable header")
    rel = obj.get_section_by_name(".rela" + sec.name)
    methods = {}
    for r in rel.iter_relocations():
        j = r["r_offset"]
        require(r["r_info_type"] == 1 and not r["r_addend"], "method pointer")
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        x, t = p.resolve(obj, ref)
        group, hits = G["section"](p, x, t)
        require(("PadAdapter" in ref.name if key == 48 else "fmt..Debug" in ref.name) and hits,
                "compiler method")
        methods[j] = dict(symbol=ref.name, source=digest(group[2]), compatible=hits)
    require(sorted(methods) == list(range(24, key, 8)), "complete method table")
    base, size = p.relro["sh_addr"], p.relro["sh_size"]
    tables = {}
    for slot, q in p.slots.items():
        b = slot-24
        if q not in p.frames or b % 8 or not base <= b <= base+size-key:
            continue
        if read(p.relro, b, 24) != raw[:24]:
            continue
        functions = [p.slots.get(b+j) for j in sorted(methods)]
        if all(t in p.frames for t in functions):
            tables[b] = functions
    strict = [b for b, fs in tables.items() if all(t in methods[j]["compatible"]
              for j, t in zip(sorted(methods), fs, strict=True))]
    facts["tables"][key] = dict(methods=methods, tables=tables, strict=sorted(strict))
    if key == 48:
        require(len(strict) == 1, "PadAdapter compiler table")
        opts = strict
    else:
        opts = sorted(strict) + sorted(tables.keys()-set(strict))
    return opts, "vtable", dict(size=key, header=raw[:24].hex())


def plans(p, v, group, helpers, facts):
    obj, t, raw, refs = group
    fields, options, labels, evidence = [], {}, {}, {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        require(a == -4 and name, "formatter references")
        if k == 2:
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            if sec.name.startswith(".rodata"):
                opts, role, proof = literal(p, sec, y, facts)
            else:
                require(sec.name.startswith(".data.rel.ro") and y["st_value"] == 0, "vtable origin")
                opts, role, proof = vtable(p, x, sec, facts)
        else:
            opts, role, proof = J["options"](p, obj, ref, {})
            if k == 4:
                require("fmt..Debug" in name and role == "callee", "formatter call")
                proof = dict(compiler=proof, compiler_options=opts)
                opts = list(opts) + sorted(helpers-set(opts), key=lambda q: (abs(q-v), q))
            else:
                require(k == 9 and "DebugList" in name, "list entry")
        require(opts and options.setdefault(name, opts) == opts, "one domain per symbol")
        fields.append((j, k, a, name))
        labels[name], evidence[name] = role, proof
    common = {n: qs[0] for n, qs in options.items() if len(qs) == 1}
    choices = {n: qs for n, qs in options.items() if len(qs) > 1}
    return fields, common, choices, labels, evidence


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[],
                 literals={}, tables={}, selections={})
    rows, raw = W["census"](p, args, facts, lambda r: r["family"] == "core::fmt impls", 21)
    compiled, predicted, controls = {}, {}, set()
    groups = W["load"](p, args.build, "release", raw, rows, facts, compiled)
    require(rows.keys() == groups.keys(), "release templates")
    W["corroborate"](p, args.prior / W["PEER"], W["PRIOR"], facts, compiled, 15)
    helpers = methods(p, rows.keys(), facts)
    planned = {v: plans(p, v, group, helpers, facts) for v, group in groups.items()}
    for v, group in groups.items():
        fields, common, choices, labels, support = planned[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = log
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            role, proof = labels[name], support[name]
            if role == "callee" and q not in proof["compiler_options"]:
                facts["extended"].append(dict(caller=v, field=j, method=q, registered=p.reg.get(q, {}).get("id")))
            if role == "vtable":
                table = facts["tables"][proof["size"]]
                facts["selections"][v] = dict(address=q, methods=table["tables"][q], strict=q in table["strict"])
            link = F["field"](ref, role, q, proof)
            if name in choices:
                link["basis"] = "whole-body trial"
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
