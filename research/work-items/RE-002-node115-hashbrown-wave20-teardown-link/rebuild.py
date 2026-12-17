"""Check Wave 20 A destructor callers and their jump tables and Arc slots."""
import argparse
import runpy
import json
import struct
from pathlib import Path

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-maps-link/rebuild.py"))
I, M, G, F, S, J, PEER, PRIOR, digest, read, require = (
    A[k] for k in ("I", "M", "G", "F", "S", "J", "PEER", "PRIOR", "digest", "read", "require")
)

H = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-glue-link/rebuild.py"))
SITES = {
    0x14a7f20, 0x14a8120, 0x14d3ff0, 0x14eff00, 0x1529da0, 0x1529ed0, 0x152a740, 0x152b9c0,
    0x152d0f0, 0x1539780, 0x1588b70, 0x1588fa0, 0x15aad90, 0x15b9cd0, 0x15ba3b0, 0x15bb010,
    0x15bf4d0, 0x15c86f0, 0x15da4d0, 0x15dd730, 0x15dfa60, 0x15f1950, 0x169c190, 0x169c7c0,
    0x169dbf0, 0x16a3430, 0x16b65d0, 0x16b6d20, 0x16b6fe0, 0x16b7270, 0x16b8cf0, 0x16cd2c0,
    0x16cd6f0, 0x16d9bf0, 0x16da500, 0x16dc700, 0x16e7430, 0x1713f00, 0x171a7d0, 0x1726160,
    0x172ee00, 0x172ef80, 0x172f9f0, 0x187c0b0, 0x187f4c0, 0x1881ad0, 0x18823f0, 0x18836c0,
    0x1885830, 0x1891450, 0x230e430, 0x2310360, 0x2429800, 0x24a7ad0, 0x24acec0, 0x24acf90,
    0x29e13a0, 0x29e15d0, 0x29e5ee0, 0x29f1fc0, 0x29f2c40, 0x29f3180, 0x2a9c360, 0x2aa0dc0,
    0x2aaa7c0, 0x2aaacd0, 0x2aae7a0, 0x2ab04c0, 0x2ac2f90, 0x2ac86c0, 0x2c8bc50, 0x2c96a50,
    0x2df70f0, 0x2e65e60, 0x2e71ee0, 0x2e87240, 0x2e8ba00, 0x2e996d0, 0x2ee9260, 0x3017040,
}
EXTERNAL = ("close", "SSL_CTX_free", "SSL_free", "BIO_meth_free", "syscall")


def pools(p, args, facts):
    result = {}
    for name in ("drop_in_place", "Drop$GT$4drop", "9drop_slow", "Pool$LT$T$GT$3new"):
        sites = {q for q, r in p.reg.items() if name in r["label"]}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "registered helper FDE")
        result[name] = sites
    result["9drop_slow"] = {q for q, dest in p.got.items() if dest in result["9drop_slow"]}
    facts["registered"] = {k: sorted(v) for k, v in result.items()}
    for name in ("drop-loop-link", "deque-cleanup-link"):
        path = args.prior / ("RE-002-node115-wave20-" + name)
        data = (path / "finite-comparison.json").read_bytes()
        doc = json.loads(data)
        require(digest(data) == H["STAMPS"][name]["finite-comparison.json"] and
                doc["target_sha256"] == S["TARGET"], "screened helper packet")
        facts["inputs"][name] = digest(data)
        if name == "drop-loop-link":
            nearby = doc["fallback_pool"]
            require(len(nearby) == 3954 and all(96 <= p.frames[q]-q <= 2048 for q in nearby), "loop pool")
            for key in ("drop_in_place", "Drop$GT$4drop"):
                result[key].update(set(nearby) - SITES)
        else:
            require(len(doc["arc_candidates"]) == 166, "arc slots")
            for slot, item in doc["arc_candidates"].items():
                q = p.got[int(slot)]
                require(q == item["start"] and item["length"] == p.frames[q]-q and
                        digest(read(p.text, q, item["length"])) == item["sha256"] and
                        min(item["decrement"]) < max(item["sdallocx"]), "arc release")
                if q not in SITES:
                    result["9drop_slow"].add(int(slot))
    facts["families"] = {name: sorted(options) for name, options in result.items()}
    return result


def short_table(p, v, group, obj, symbol, facts):
    """Check the independent read-only table with all compiler-provided targets."""
    x, y = p.resolve(obj, symbol)
    sec = x.get_section(y["st_shndx"])
    rel = x.get_section_by_name(".rela" + sec.name)
    require(x is obj and sec.data() == bytes(16) and sec["sh_addralign"] >= 4 and
            not y["st_value"] and rel is not None, "jump table data")
    symtab = x.get_section(rel["sh_link"])
    offsets = []
    for i, item in enumerate(rel.iter_relocations()):
        target = symtab.get_symbol(item["r_info_sym"])
        field = item["r_offset"]
        require(field == 4*i and item["r_info_type"] == 2 and target["st_shndx"] ==
                group[1]["st_shndx"] and not target["st_value"], "caller-relative entry")
        offsets.append(item["r_addend"] - field)
    require(len(offsets) == 4, "jump table slots")
    instructions = {ins.address for ins in p.md.disasm(group[2], v)}
    require(all(v+offset in instructions for offset in offsets), "entry destinations")
    # For each external aligned table base, its first signed word must
    # branch to the first compiler label. Verify the three other entries
    # before accepting it. No relocation from the caller is decoded here.
    require(p.base % 4 == 0, "aligned rodata")
    values = [v+j for j in offsets]
    hits = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", p.ro[:len(p.ro)//4*4])):
        q = p.base + 4*i
        if q+delta != values[0]:
            continue
        encoded = struct.pack("<4i", *(value-q for value in values))
        if p.ro[4*i:4*i+16] == encoded:
            require(p.ro[4*i+4:4*i+20] != encoded, "wrong table offset")
            hits.append(dict(base=q, destinations=values, encoded=encoded.hex(), sha256=digest(encoded)))
    table, = hits
    facts.setdefault("jump_tables", {})[v] = table
    return table["base"]


def constant8(p, obj, ref):
    _, kind, addend, s = ref
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    i = y["st_value"]
    require(kind == 2 and addend in (-5, -4) and sec.name == ".rodata.cst8" and
            sec["sh_entsize"] == 8 and i % 8 == 0 and i+8 <= sec["sh_size"] and
            not x.get_section_by_name(".rela" + sec.name), "mergeable literal")
    cell = sec.data()[i:i+8]
    hits = []
    at = p.ro.find(cell)
    while at >= 0:
        if (p.base+at) % 8 == 0:
            hits.append(p.base+at)
        at = p.ro.find(cell, at+1)
    return hits, "literal", dict(compiler=cell.hex(), section=sec.name, offset=i)


def plans(p, v, group, table, families, facts):
    obj, t, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        key = next((x for x in families if x in name), None) if k in (4, 9) else None
        if key and (k == 9) != (key == "9drop_slow"):
            key = None
        if name in EXTERNAL:
            require(k == 9 and a == -4, "external GOT field")
            candidates, role, proof = [p.imports[name]], "import", name
        elif k == 2 and name.startswith(".rodata._ZN4core3ptr"):
            size = obj.get_section(s["st_shndx"])["sh_size"]
            fn = short_table if size == 16 else A["jump_table"]
            base = fn(p, v, group, obj, s, facts)
            candidates, role, proof = [base], "table", facts["jump_tables"][v]
        elif k == 2 and name.startswith(".LCPI"):
            width = obj.get_section(s["st_shndx"])["sh_entsize"]
            fn = constant8 if width == 8 else A["constant"]
            candidates, role, proof = fn(p, obj, ref)
        else:
            try:
                candidates, role, proof = J["options"](p, obj, ref, table)
            except ValueError as exc:
                require(str(exc) == "compiler callee" and key, "unsupported helper " + name)
                x, y = p.resolve(obj, s)
                helper = x.get_section(y["st_shndx"]).data()
                candidates, role = [], "callee" if k == 4 else "GOT"
                proof = dict(size=len(helper), compiler=digest(helper), candidates=[])
        if key:
            proof = dict(family=key, compiler_proof=proof, compiler_candidates=list(candidates))
            candidates = list(candidates) + sorted(families[key] - set(candidates))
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
    rows, raw = A["census"](p, args, facts, lambda r: r["start"] in SITES, 80)
    require(rows.keys() == SITES, "all selected sites")
    compiled, predicted, controls = {}, {}, set()
    families = pools(p, args, facts)
    groups, by_site = {}, {}
    for h in sorted({r["harness"] for r in rows.values()}):
        subset = {v: r for v, r in rows.items() if r["harness"] == h}
        facts["harnesses"][h] = len(subset)
        current = A["sections"](p, args.build / h, subset, raw, facts, compiled)
        groups.update(current)
        for v, group in current.items():
            by_site[v] = plans(p, v, group, table, families, facts)
    require(rows.keys() == groups.keys(), "all harness sections")
    A["corroborate"](p, args.prior / PEER, PRIOR, facts, compiled, 35)
    for v, group in groups.items():
        common, choices, fields, labels, support = by_site[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        ordered = {}
        for name, candidates in choices.items():
            info = support[name]
            if isinstance(info, dict) and "family" in info:
                ordered[name] = dict(first=info["compiler_candidates"], append_sorted=info["family"])
            else:
                ordered[name] = candidates
        facts["trials"][v] = dict(log, ordered=ordered)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            dest = p.got.get(q) if k == 9 else q
            if dest in groups:
                origin = support[name].get("compiler_proof", support[name])
                if origin["compiler"] != rows[dest]["source_body_sha256"]:
                    require("family" in support[name] and dest in facts["registered"][support[name]["family"]],
                            "internal alternative requires a registered helper")
                    facts.setdefault("layout_edges", []).append(dict(caller=v, offset=j, target=dest,
                        compiler=origin["compiler"], registered=rows[dest]["source_body_sha256"]))
                else:
                    require(origin["size"] == len(groups[dest][2]), "internal compiler extent")
                facts["internal"].append(dict(caller=v, offset=j, target=dest, reference=name,
                                              callee=rows[dest]["source_symbol"]))
            proof = support[name]
            if isinstance(proof, dict) and "compiler_candidates" in proof and q not in proof["compiler_candidates"]:
                facts["extended"].append(dict(caller=v, offset=j, destination=q, function=dest,
                                              family=proof["family"], registered=p.reg.get(dest, {}).get("id")))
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
