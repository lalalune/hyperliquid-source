"""Rebuild Wave 20 VecDeque methods and their allocation and iterator references."""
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
W20 = "RE-001-node115-wave20-unattributed-b-census"
STAMPS = ("2f59b1c863292fe81ff793bd34f9a8af6c4bdfb5b16e4d72be4f47af5580328f",
          "d172ee78a1284ae7d0a37256dacf7dea2c49fb93ba013bb980693dc88dc0cf85")
FAMILIES = ("4fold", "8try_fold", "drop_in_place", "8grow_one")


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
        require(reg["id"] == f"node115-w20-unattributed-b-{v:x}" and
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


def families(p, guard, fixed, facts):
    result = {}
    for name in FAMILIES:
        sites = {q for q, r in p.reg.items() if name in r["label"] and
                 (name == "8grow_one" or "vec_deque" in r["label"])}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "family body")
        result[name] = sorted(sites)
    order = sorted(p.frames)
    rank = {v: i for i, v in enumerate(order)}
    facts["neighbors"] = {}
    for key in ("4fold", "8try_fold", "drop_in_place"):
        sites = result[key]
        heads = {read(p.text, q, 5) for q in sites}
        near = {order[i] for q in sites for i in range(max(0, rank[q]-16), min(len(order), rank[q]+17))}
        extra = {}
        for q in sorted(near-set(sites)-guard):
            n = p.frames[q]-q
            if not 64 <= n <= 1024 or read(p.text, q, 5) not in heads:
                continue
            data = read(p.text, q, n)
            calls = []
            if key == "drop_in_place":
                for ins in p.md.disasm(data, q):
                    if ins.size == 6 and ins.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                        slot = ins.address + 6 + int.from_bytes(ins.bytes[2:], "little", signed=True)
                        if slot == fixed["_rjem_sdallocx"]:
                            calls.append(ins.address)
                if not calls:
                    continue
            extra[q] = dict(sha256=digest(data), length=n, frees=calls)
        facts["neighbors"][key] = extra
        result[key] = sorted(set(sites) | extra.keys())
    return result


def plans(p, v, group, table, families, fixed):
    obj, _, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        family = next((key for key in FAMILIES if key in name), None)
        try:
            if name == "_rjem_realloc":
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


def load(p, build, profile, raw, rows, facts, compiled):
    deps = build / "x86_64-unknown-linux-gnu" / profile / "deps"
    files = sorted(f for f in sorted(deps.glob("hl_w20_unb_bin-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_", "core-", "std-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    index = defaultdict(list)
    for name, (obj, t) in p.symbols.items():
        if t["st_info"]["type"] == "STT_FUNC":
            key = digest(obj.get_section(t["st_shndx"]).data())
            index[name.split(".llvm.")[0], key].append((obj, t))
    groups = {}
    for v, r in rows.items():
        if r["profiles"][0] != profile:
            continue
        key = r["source_body_sha256"]
        matches = index[r["source_symbol"].split(".llvm.")[0], key]
        require(len(matches) == 1, "unique member")
        group, hits = G["section"](p, *matches[0])
        n, i = r["end"]-v, r["source_offset"]
        require(v in hits and group[2] == raw[i:i+n] and
                [(f["offset"], f["kind"], f["addend"], f["width"]) for f in r["relocations"]] ==
                [(j, k, a, 4) for j, k, a, s in group[3]], "complete section and relocation table")
        G["register"](p, v, group, facts)
        require(p.rows[v]["original_equal"] == r["raw_equal_bytes"], "prior count")
        facts["sources"][v].update(original_offset=i, original_symbol=r["source_symbol"],
                                   profile=profile, candidates=hits)
        groups[v] = compiled[key] = group
    return groups


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[])
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    rows, raw = census(p, args, facts, lambda r: r["family"] == "alloc::collections::vec_deque", 233)
    report = (args.prior / K["CLONE"] / "linked-comparison.json").read_bytes()
    require(digest(report) == K["STAMPS"][K["CLONE"]]["linked-comparison.json"], "allocator bindings")
    fixed = json.loads(report)["fixed_bindings"]
    facts["inputs"][K["CLONE"]] = digest(report)
    compiled, predicted, controls = {}, {}, set()
    groups = load(p, args.build, "release", raw, rows, facts, compiled)
    require(rows.keys() == groups.keys(), "release templates")
    corroborate(p, args.prior / PEER, PRIOR, facts, compiled, 204)
    facts["families"] = families(p, rows.keys(), fixed, facts)
    by_site = {v: plans(p, v, group, table, facts["families"], fixed) for v, group in groups.items()}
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
