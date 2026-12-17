"""Solve remaining Wave 12 quicksort calls, including the doubly deferred interval."""
import argparse
from itertools import product
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-drop-link/rebuild.py"))
C, M, D, G, Y, S, T, F, digest, read, require = (
    B[k] for k in ("C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
TRIPLES = "RE-002-node115-quicksort-triples-link"
SIBLINGS = "RE-002-node115-quicksort-siblings"
STAMPS = {
    "rebuild.py": "b67175831982cb2dd6c4f0ef1fd65107771729b5c764cf68be626ecfb46c8db1",
    "finite-code.bin": "8558992465a1819d2fc3adbcf4326964c25f9717a517168c1d1386c1d0316a8a",
    "finite-comparison.json": "ed3290aa88beeabd42cc01e4b840d7cfd9c06886e3f477e3de92cabeb2b06ba3",
    "linked-code.bin": "8bd09d5cb22ea873e32b7db9f7bedb44730dee51b5fa687fbffeb13ecb9b4cae",
    "linked-comparison.json": "b27260f13f2b76e3f7fc29bfd6b43d442872e4aa50b13aa9b6eeac58fddde9b7",
}
PARTIAL = {
    "rebuild.py": "34cd8256012316a1c9bbc1ad53031e928643269ed34862e184f6dcfac6be3616",
    "placed.bin": "8e893f1f77a441f289024df97c34c327ca6a4917f8ec4de9364d56338ae68d66",
    "rejected.bin": "f8b031a7068a360f459f1b307c5aa42473df8690160db056b4598b8bfe8a9677",
    "comparison.json": "dc13d89089fb9863bfc5e800bdc4cffb90c218a30c21faf3596640244faf0479",
    "earlier-sort.json": "7f87853dd1d4530b3242c553dea91ed6f2043cc56541170c3e58044a1ff7aba0",
    "previous.json": "a96c873aaf9aa8f9c87888badac558d207447bef0d4d5039257f32421b1474e2",
}


def prior(p, facts, archived, originals, prev, r):
    v, n = r["start"], r["bytes"]
    reg = p.reg[v]
    pointer = reg["prior_candidate"]
    index, = pointer["pointer"]
    src, old = reg["source"], originals[index]
    require(pointer["path"].endswith(SIBLINGS + "/previous.json") and old["id"] == reg["id"] == prev["id"]
            and old["source"]["body_sha256"] == prev["unlinked_sha256"] == r["source_body_sha256"]
            and old["source"]["offset"] == r["source_body_offset"] and
            old["target_body_sha256"] == r["target_body_sha256"] == prev["target_body_sha256"],
            "unlinked pointer")
    off = src["offset"]
    data = archived["placed.bin"][off:off+n]
    native = read(p.text, v, n)
    require(src["path"].endswith(SIBLINGS + "/placed.bin") and prev["source_offset"] == off and
            digest(data) == src["body_sha256"] == prev["source_body_sha256"] and
            prev["differences"] == [i for i, b in enumerate(data) if b != native[i]], "partial replay")
    if "rejected_offset" in prev:
        i = prev["rejected_offset"]
        rejected = archived["rejected.bin"][i:i+n]
        require(digest(rejected) == prev["rejected_sha256"] and
                prev["wrong_bytes"] == [j for j, b in enumerate(rejected) if b != native[j]], "rejected replay")
    facts["prior_substitutions"].append(dict(prev, before_raw_equal_bytes=r["raw_equal_bytes"],
                                              raw_equal_bytes=n-len(prev["differences"])))


def external(p, args, v, facts):
    # The original compiler symbol pair had no local hits. Use the
    # same radius and independently registered rust-core families.
    groups = {}
    for marker in ("median3_rec", "small_sort_general_with_scratch"):
        choices = {}
        for q, reg in sorted(p.reg.items()):
            if reg.get("dependency") != "rust-core" or marker not in reg["label"] or abs(q-v) >= 2**21:
                continue
            src = reg["source"]
            start, n = src["offset"], src.get("length", reg["end"]-q)
            file = args.prior / Path(src["path"]).parent.name / Path(src["path"]).name
            code = file.read_bytes()[start:start+n]
            native = read(p.text, q, n)
            require(p.frames[q] == reg["end"] == q+n and digest(code) == src["body_sha256"] and
                    digest(native) == reg["target_body_sha256"], "outside helper")
            fields = []
            if reg.get("relocations"):
                ref = reg["relocations"]
                file = args.prior / Path(ref["path"]).parent.name / Path(ref["path"]).name
                fields = json.loads(file.read_bytes())
                for k in ref["pointer"]:
                    fields = fields[k]
            pending = {j for f in fields for j in range(f["offset"], f["offset"]+f["width"])}
            require(all(code[j] == native[j] for j in range(n) if j not in pending), "external helper geometry")
            choices[q] = dict(id=reg["id"], name=reg["label"], length=n, source_sha256=digest(code),
                              sha256=digest(native), unresolved=fields)
        groups[marker] = choices
    require(list(map(len, groups.values())) == [8, 7], "registered helper alternatives")
    facts["outside_helpers"] = groups
    return groups


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    Q, packets = B["replay"](args.prior / TRIPLES, STAMPS, lambda u: u["generate"](args.build.resolve()))
    sibling, archives = B["replay"](args.prior / SIBLINGS, PARTIAL,
                                    lambda u: u["replay"](args.build.resolve(), args.previous.read_bytes()))
    measured = json.loads(packets["finite-comparison.json"])
    old = {r["id"]: r for r in measured["records"]}
    originals = json.loads(archives["previous.json"])
    registered = {r["start"]: r for r in json.loads(archives["comparison.json"])["records"]}
    facts.update(inputs={TRIPLES: STAMPS, SIBLINGS: PARTIAL}, finite_only=[], nearest_exact=[],
                 previous_registry_sha256=sibling["BASE"], deferred=measured["deferred"])
    rows, raw = C["census"](p, args, facts, lambda r: r["source_symbol"].startswith(Q["QUICK"]))
    require(len(rows) == 221 and len(old) == 307, "remaining quicksort cohort")

    # Regenerate all common terms with every quicksort interval blank.
    image = bytearray(Q["S"]["NODE"].read_bytes())
    delta = p.text["sh_offset"] - p.text["sh_addr"]
    census = json.loads((args.prior / C["COLL"] / "census.json").read_bytes())
    all_rows = {r["start"]: r for r in census["windows"] if r["source_symbol"].startswith(Q["QUICK"])}
    for q, row in all_rows.items():
        image[q+delta:row["end"]+delta] = bytes(row["bytes"])
    plans, _, _ = sibling["common"](bytes(image), all_rows, args.build.resolve(), p.frames, delta)
    del image
    B["symbols"](p, args.build)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        previous = registered[v]
        prior(p, facts, archives, originals, previous, r)
        group, hits = G["section"](p, *p.symbols[r["source_symbol"]])
        C["register"](p, facts, r, raw, group, hits)
        compiled[digest(group[2])] = group
        code, fields, fixed, witnesses, names, choices = plans[v]
        require(code == group[2] and [list(f) for f in fields] == previous["fields"] and
                all(previous["bindings"][k] == a for k, a in fixed.items()), "blinded common placements")
        defer = r["id"] not in old
        if defer:
            require(v == 0x2eef110 and not any(choices) and measured["deferred"][0]["id"] == r["id"],
                    "original empty choices")
            outside = external(p, args, v, facts)
            choices = [sorted(next(group for name, group in outside.items() if name in n)) for n in names]
        near = tuple(min(group, key=lambda q: (abs(q-v), q)) for group in choices)
        trials = {}
        for pair in product(*choices):
            design = {**fixed, **dict(zip(names, pair, strict=True))}
            trials[pair] = Q["U"]["place"](code, fields, v, design)
        choice, = [pair for pair, data in trials.items() if digest(data) == r["target_body_sha256"]]
        (facts["nearest_exact"] if near == choice else facts["finite_only"]).append(v)
        facts["trials"][v] = dict(count=len(trials), choices=dict(zip(names, choices)), nearest=near, selected=choice,
                                  sequence_sha256=digest(b"".join(trials.values())), fallback=defer)
        if not defer:
            prev = old[r["id"]]
            off = prev["offset"]
            require(prev["trials"] == len(trials) and all(dict(zip(names, choices))[s] == tuple(qs)
                    for s, qs in prev["choices"].items()) and trials[choice] ==
                    packets["finite-code.bin"][off:off+len(code)], "complete earlier search")
        solved = {**fixed, **dict(zip(names, choice, strict=True))}
        links = []
        for ref, (j, k, add, name) in zip(group[3], fields, strict=True):
            require(ref[:3] == (j, k, add), "compiler field")
            q = solved[name]
            role = {2: "location", 4: "callee", 9: "GOT"}[k]
            link = F["field"](ref, role, q, name)
            if name in names:
                link["basis"] = "nearest" if choice == near else "whole-body trial"
                controls.update((v, j, alt) for alt in choices[names.index(name)] if alt != q)
            else:
                controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("previous", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
