"""Recheck Wave 20 map methods, cleanup jump tables and hex constants."""
import argparse
import json
import struct
from collections import defaultdict
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


K = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-clone-link/rebuild.py"))
J = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sequences-link/rebuild.py"))
PEER, PRIOR = C["PEER"], C["PRIOR"]
W20 = "RE-001-node115-wave20-unattributed-a-census"
STAMPS = ("619b4d31f347dcf1c2eec7cf4cfd1478f7367eadd3825bac584ff05c97a91dd0",
          "db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97")
FAMILIES = ("VacantEntry", "dying_next", "io..error..Error", "IndexMap")


def census(p, args, facts, include, count):
    path = args.prior / W20
    listing, raw = [(path / n).read_bytes() for n in ("windows.json", "bodies.bin")]
    require((digest(listing), digest(raw)) == STAMPS, "Wave 20 census")
    data = json.loads(listing)
    require(data["target_sha256"] == S["TARGET"], "target digest")
    templates = {r["start"]: r for r in data["windows"]}
    rows = {}
    for r in data["records"]:
        if not include(r):
            continue
        v = r["start"]
        reg, src = p.reg.get(v), templates[v]
        if reg is None or reg["id"] != src["id"] or reg["target_body_sha256"] == reg["source"]["body_sha256"]:
            facts["excluded"].append(v)
            continue
        require(reg["id"] == f"node115-w20-unattributed-a-{v:x}" and
                reg["target_body_sha256"] == src["target_body_sha256"] and reg["end"] == p.frames[v] == r["end"]
                and reg["dependency"] == src["dependency"] and
                src["source"]["offset"] == r["source_offset"] and
                src["source"]["body_sha256"] == r["source_body_sha256"] and
                src["source"]["path"].endswith(W20 + "/bodies.bin"), "registered original template")
        rows[v] = r
    require(len(rows) == count, "Wave 20 cohort")
    facts.update(inputs={W20: STAMPS})
    return rows, raw


def corroborate(p, path, stamps, facts, compiled, expected):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    rejected = (path / "rejected.bin").read_bytes()
    require((digest(raw), digest(db), digest(rejected)) == stamps[:3] and json.loads(db)["target_sha256"] == S["TARGET"],
            "previous partial evidence")
    facts["previous"] = stamps
    previous = (path / "previous.json").read_bytes()
    require(digest(previous) == stamps[3], "peer prior snapshot")
    originals = json.loads(previous)
    reports = {r["start"]: r for r in json.loads(db)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        key = row["source"]["body_sha256"]
        prior = p.reg[v]["source"]
        if prior["body_sha256"] == key:
            require(v not in reports and prior["offset"] == facts["sources"][v]["original_offset"] and
                    prior["path"].endswith(W20 + "/bodies.bin"), "unlinked registration")
            continue
        r = reports[v]
        pointer = p.reg[v]["prior_candidate"]
        require(pointer["path"].endswith(PEER + "/previous.json") and pointer["pointer"] == [r["prior_index"]],
                "prior pointer")
        orig = originals[r["prior_index"]]
        require(orig["id"] == row["id"] and orig["target_body_sha256"] == row["target_body_sha256"] and
                orig["source"]["path"].endswith(W20 + "/bodies.bin") and
                orig["source"]["body_sha256"] == key and orig["source"]["offset"] ==
                facts["sources"][v]["original_offset"], "original census slot")
        obj, t, code, refs = compiled[key]
        native = read(p.text, v, len(code))
        placed, trial = bytearray(code), bytearray(code)
        remaining = {f["offset"] for f in r["relocations"]}
        for (j, k, a, s), q in zip(refs, r["destinations"], strict=True):
            struct.pack_into("<i", trial, j, q-v-j+a)
            if j not in remaining:
                placed[j:j+4] = trial[j:j+4]
        off = r["source_offset"]
        i = r["rejected_offset"]
        require(rejected[i:i+len(code)] == trial, "rejected peer trial")
        require(r["id"] == row["id"] and r["unlinked_sha256"] == key and
                r["before_raw_equal_bytes"] == row["original_equal"] and r["trial_sha256"] == digest(trial) and
                r["source_body_sha256"] == prior["body_sha256"] == digest(placed) and
                off == prior["offset"] and placed == raw[off:off+len(code)], "prior and rejected operands")
        for tag, data in (("raw", placed), ("trial", trial)):
            require(r[tag+"_difference_offsets"] == [j for j, b in enumerate(data) if b != native[j]],
                    "previous mismatch positions")
        facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == expected, "previous peer partials")


def sections(p, root, rows, raw, facts, compiled):
    import re
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    wanted = {(r["source_symbol"], r["source_body_sha256"]) for r in rows.values()}
    names = {s for s, _ in wanted}
    scan = re.compile(b"|".join(re.escape(s.encode()) for s in sorted(names)))
    matches = defaultdict(list)
    files = sorted(root.glob("**/deps/*.rcgu.o"))
    for path in files:
        blob = path.read_bytes()
        if not scan.search(blob) or blob[:4] != b"\x7fELF":
            continue
        obj = ELFFile(BytesIO(blob))
        obj.filename = path.name
        for t in obj.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(t["st_shndx"], int) or t["st_info"]["type"] != "STT_FUNC":
                continue
            name = t.name.split(".llvm.")[0]
            if name not in names:
                continue
            key = (name, digest(obj.get_section(t["st_shndx"]).data()))
            if key in wanted:
                matches[key].append((obj, t))
    groups = {}
    for v, r in rows.items():
        key = (r["source_symbol"], r["source_body_sha256"])
        choices = matches[key]
        require(choices, f"matching harness member {root.name} {v:#x}")
        group, hits = G["section"](p, *choices[0])
        def layout(g):
            return [(j, k, a, 4) for j, k, a, _ in g[3]]
        if len(choices) > 1:
            for pair in choices[1:]:
                alternate, places = G["section"](p, *pair)
                require(alternate[2] == group[2] and hits == places and layout(group) == layout(alternate),
                        "duplicate code and relocation geometry")
            facts["duplicates"][v] = [(obj.filename, t.name) for obj, t in choices]
        n, i = r["end"]-v, r["source_offset"]
        require(v in hits and group[2] == raw[i:i+n] and
                [(f["offset"], f["kind"], f["addend"], f["width"]) for f in r["relocations"]] ==
                layout(group), "complete section and relocation table")
        G["register"](p, v, group, facts)
        require(p.rows[v]["original_equal"] == r["raw_equal_bytes"], "prior count")
        facts["sources"][v].update(original_offset=i, original_symbol=r["source_symbol"],
                                   harness=r["harness"], candidates=hits)
        groups[v] = compiled[key[1]] = group
    required = {s.name for obj, t, code, fields in groups.values() for j, k, a, s in fields
                if not isinstance(s["st_shndx"], int) and s.name not in p.imports}
    syms = {}
    if required:
        scan = re.compile(b"|".join(re.escape(s.encode()) for s in sorted(required)))
        for path in files:
            blob = path.read_bytes()
            if not scan.search(blob) or blob[:4] != b"\x7fELF":
                continue
            obj = ELFFile(BytesIO(blob))
            obj.filename = path.name
            for t in obj.get_section_by_name(".symtab").iter_symbols():
                if isinstance(t["st_shndx"], int) and t.name in required:
                    syms[t.name] = obj, t
    p.symbols = syms
    return groups

def jump_table(p, v, group, obj, symbol, facts):
    """Check the independent read-only table with all compiler-provided targets."""
    x, y = p.resolve(obj, symbol)
    sec = x.get_section(y["st_shndx"])
    rel = x.get_section_by_name(".rela" + sec.name)
    require(x is obj and sec.data() == bytes(28) and sec["sh_addralign"] >= 4 and
            not y["st_value"] and rel is not None, "jump table data")
    symtab = x.get_section(rel["sh_link"])
    offsets = []
    for i, item in enumerate(rel.iter_relocations()):
        target = symtab.get_symbol(item["r_info_sym"])
        field = item["r_offset"]
        require(field == 4*i and item["r_info_type"] == 2 and target["st_shndx"] ==
                group[1]["st_shndx"] and not target["st_value"], "caller-relative entry")
        offsets.append(item["r_addend"] - field)
    require(len(offsets) == 7, "jump table slots")
    instructions = {ins.address for ins in p.md.disasm(group[2], v)}
    require(all(v+offset in instructions for offset in offsets), "entry destinations")
    # For each external aligned table base, its first signed word must
    # branch to the first compiler label. Verify the six other entries
    # before accepting it. No relocation from the caller is decoded here.
    require(p.base % 4 == 0, "aligned rodata")
    values = [v+j for j in offsets]
    hits = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", p.ro[:len(p.ro)//4*4])):
        q = p.base + 4*i
        if q+delta != values[0]:
            continue
        encoded = struct.pack("<7i", *(value-q for value in values))
        if p.ro[4*i:4*i+28] == encoded:
            require(p.ro[4*i+4:4*i+32] != encoded, "wrong table offset")
            hits.append(dict(base=q, destinations=values, encoded=encoded.hex(), sha256=digest(encoded)))
    table, = hits
    facts.setdefault("jump_tables", {})[v] = table
    return table["base"]


def families(p, guard, fixed, facts):
    result = {}
    for name in (*FAMILIES, "reserve_rehash"):
        sites = {q for q, r in p.reg.items() if name in r["label"] and q not in guard}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "registered helper family")
        result[name] = sorted(sites)
    heads = {read(p.text, q, 8) for q in result["reserve_rehash"]}
    pool = {}
    for slot, q in p.got.items():
        if q not in p.frames or q in guard or not 320 <= p.frames[q]-q <= 5400:
            continue
        data = read(p.text, q, p.frames[q]-q)
        if data[:8] not in heads or data.count(b"\x0f\xd7") < 2:
            continue
        masks, calls = [], set()
        for ins in p.md.disasm(data, q):
            if ins.mnemonic == "pmovmskb":
                masks.append(ins.address)
            if ins.size == 6 and ins.bytes[:2] == b"\xff\x15":
                calls.add(ins.address + 6 + struct.unpack_from("<i", ins.bytes, 2)[0])
        if len(masks) >= 2 and {fixed["_rjem_malloc"], fixed["_rjem_sdallocx"]} <= calls:
            pool[slot] = dict(function=q, masks=masks, calls=sorted(calls),
                              length=len(data), sha256=digest(data))
    facts["rehash"] = pool
    result["reserve_rehash"] = sorted(pool)
    return result


def constant(p, obj, ref):
    _, kind, addend, s = ref
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    i = y["st_value"]
    require(kind == 2 and addend in (-5, -4) and sec.name == ".rodata.cst16" and
            sec["sh_entsize"] == 16 and i % 16 == 0 and i+16 <= sec["sh_size"] and
            not x.get_section_by_name(".rela" + sec.name), "mergeable literal")
    cell = sec.data()[i:i+16]
    hits = []
    at = p.ro.find(cell)
    while at >= 0:
        if (p.base+at) % 16 == 0:
            hits.append(p.base+at)
        at = p.ro.find(cell, at+1)
    return hits, "literal", dict(compiler=cell.hex(), section=sec.name, offset=i)


def plans(p, v, group, table, families, fixed, facts):
    obj, _, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        family = next((key for key in FAMILIES if key in name), None)
        if "reserve_rehash" in name:
            family = "reserve_rehash"
        try:
            if k == 2 and name.startswith(".rodata._ZN4core3ptr"):
                base = jump_table(p, v, group, obj, s, facts)
                candidates, role, proof = [base], "table", facts["jump_tables"][v]
            elif k == 2 and (name.startswith(".LCPI") or (isinstance(s["st_shndx"], int)
                              and obj.get_section(s["st_shndx"]).name == ".rodata.cst16")):
                candidates, role, proof = constant(p, obj, ref)
            elif name == "_rjem_realloc":
                slot = fixed[name]
                require(k == 9 and slot in p.got and p.got[slot] in p.frames, "allocator slot")
                candidates, role, proof = [slot], "import", dict(binding=name, helper=p.got[slot])
            else:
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
            if k == 9 and family != "reserve_rehash":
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
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[], duplicates={}, harnesses={})
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    rows, raw = census(p, args, facts, lambda r: r["crate"] == "const-hex" or
                       any(s in r["source_symbol"] for s in ("hashbrown", "btree", "indexmap")), 28)
    report = (args.prior / K["CLONE"] / "linked-comparison.json").read_bytes()
    require(digest(report) == K["STAMPS"][K["CLONE"]]["linked-comparison.json"], "allocator bindings")
    fixed = json.loads(report)["fixed_bindings"]
    facts["inputs"][K["CLONE"]] = digest(report)
    compiled, predicted, controls = {}, {}, set()
    facts["families"] = families(p, rows.keys(), fixed, facts)
    groups, by_site = {}, {}
    for h in sorted({r["harness"] for r in rows.values()}):
        subset = {v: r for v, r in rows.items() if r["harness"] == h}
        facts["harnesses"][h] = len(subset)
        current = sections(p, args.build / h, subset, raw, facts, compiled)
        groups.update(current)
        for v, group in current.items():
            by_site[v] = plans(p, v, group, table, facts["families"], fixed, facts)
    require(rows.keys() == groups.keys(), "all harness sections")
    corroborate(p, args.prior / PEER, PRIOR, facts, compiled, 4)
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
