"""Reconcile the Wave 12 VecDeque trials with all registered partial candidates."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collection-splits-link/rebuild.py"))
M, D, G, Y, S, T, F, digest, read, require = (
    C[k] for k in ("M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
COLL, PEER, STAMPS, PRIOR = (C[k] for k in ("COLL", "PEER", "STAMPS", "PRIOR"))
GROW = "RE-002-node115-vecdeque-growth-link"
GROWTH = {
    "rebuild.py": "c0e128cdb896c9630595482ec7aa9d7733a243f39eb790f5d19f182960442915",
    "linked-code.bin": "5424654f80cd6de3e754dfdcb9edd65bbab95189ca61071fce22d3b55f3e621b",
    "linked-comparison.json": "4f0ee5aa6b7036afd664a6c889f31d50db66dc3c6746e9469b38449609a8b193",
    "finite-code.bin": "2bf97bfa26bf46964913727e9e899a0cb549f218e01ba304430a4c9b0b12e845",
    "finite-comparison.json": "3fff319d5605fa90d440d65ed5992686a091f1e0c99139f628f64e394683f064",
}


def census(p, args, facts, include):
    path = args.prior / COLL
    listing, raw = [(path / fn).read_bytes() for fn in ("census.json", "bodies.bin")]
    require((digest(listing), digest(raw)) == STAMPS[COLL] and
            json.loads(listing)["target_sha256"] == S["TARGET"], "Wave 12 baseline")
    facts.setdefault("inputs", {})[COLL] = STAMPS[COLL]
    rows = {}
    for r in json.loads(listing)["windows"]:
        v = r["start"]
        if not include(r):
            continue
        reg = p.reg.get(v)
        if not reg or reg["id"] != r["id"] or reg["source"]["body_sha256"] == reg["target_body_sha256"]:
            facts["excluded"].append(v)
            continue
        require(r["target_body_sha256"] == reg["target_body_sha256"] and p.frames[v] == r["end"] ==
                reg["end"] and reg["dependency"] == r["dependency"], "registered target")
        rows[v] = r
    return rows, raw


def register(p, facts, r, raw, group, hits):
    v, n, off = r["start"], r["bytes"], r["source_body_offset"]
    obj, t, code, refs = group
    require(v in hits and raw[off:off+n] == code and digest(code) == r["source_body_sha256"] and
            [(d["offset"], d["type"], d["addend"], d["width"]) for d in r["relocations"]] ==
            [(j, k, a, 4) for j, k, a, s in refs], "source bytes and references")
    G["register"](p, v, group, facts)
    require(p.rows[v]["original_equal"] == r["raw_equal_bytes"], "initial equality")
    facts["sources"][v].update(name=T["report_name"](t.name), original_symbol=r["source_symbol"],
                                original_offset=off, candidates=hits)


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
                    prior["path"].endswith(COLL + "/bodies.bin"), "unlinked registration")
            continue
        r = reports[v]
        pointer = p.reg[v]["prior_candidate"]
        require(pointer["path"].endswith(PEER + "/previous.json") and pointer["pointer"] == [r["prior_index"]],
                "prior pointer")
        orig = originals[r["prior_index"]]
        require(orig["id"] == row["id"] and orig["target_body_sha256"] == row["target_body_sha256"] and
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


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    path = args.prior / GROW
    require(digest((path / "rebuild.py").read_bytes()) == GROWTH["rebuild.py"], "growth replay")
    U = runpy.run_path(str(path / "rebuild.py"))
    prior = U["generate"](args.build.resolve(), "gcc")
    for name, data in prior.items():
        require(digest(data) == GROWTH[name] and data == (path / name).read_bytes(), "growth packet " + name)
    reference = json.loads(prior["linked-comparison.json"])
    finite = json.loads(prior["finite-comparison.json"])
    old = {int(r["id"].rsplit("-", 1)[1], 16): r for r in finite["records"]}
    require(len(reference["deferred"]) == 7 and len(old) == 170, "complete previous cohort")
    facts.update(inputs={GROW: GROWTH}, deferred=reference["deferred"], fixed=reference["fixed_bindings"],
                 growth_candidates=reference["growth_candidates"], push_candidates=finite["push_candidates"],
                 nearest_exact=[], finite_only=[])
    rows, raw = census(p, args, facts, lambda r: r["family"] == "vec_deque")
    require(len(rows) == 159 and rows.keys() <= old.keys(), "remaining deque intervals")
    templates = U["sources"](args.build, rows.values())
    files = sorted(x for x in sorted(args.build.glob("hl_w12_coll_bin-*.hl_w12*.rcgu.o")))
    p.symbols, _ = T["objects"](files)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        key = r["source_body_sha256"]
        push = r["source_symbol"].startswith(U["PUSH"])
        options = facts["push_candidates" if push else "growth_candidates"][key]
        eligible = {int(q): symbols for q, symbols in options.items()}
        # A fixed rule provides a prediction for every caller. The
        # separate finite search retains the failures of that rule.
        near = min(eligible, key=lambda q: (abs(p.got[q] - v), q))
        trials = []
        for q, symbols in sorted(eligible.items()):
            variants = {U["place"](templates[name], v, facts["fixed"], q) for name in symbols}
            value, = variants
            trials.append((q, digest(value)))
        earlier = old[v]
        winners = [q for q, sha in trials if sha == r["target_body_sha256"]]
        chosen, = winners
        require(earlier["binding"] == chosen and earlier["nearest_helper_first_slot"] == near and
                earlier["all_matching_symbols"] == eligible[chosen] and earlier["candidates"] == len(trials),
                "finite reconciliation")
        name = earlier["source_symbol"]
        expected = U["place"](templates[name], v, facts["fixed"], chosen)
        off = earlier["offset"]
        require(name in eligible[chosen] and expected == prior["finite-code.bin"][off:off+len(expected)] and
                digest(expected) == earlier["sha256"], "earlier linked result")
        (facts["nearest_exact"] if chosen == near else facts["finite_only"]).append(v)
        facts["trials"][v] = dict(earlier=earlier, nearest=near, selected=chosen, count=len(trials),
                                  assignments=trials, new_discovery=False)
        group, hits = G["section"](p, *p.symbols[name])
        register(p, facts, r, raw, group, hits)
        compiled[key] = group
        fields = []
        for i, ref in enumerate(group[3]):
            if i:
                q = facts["fixed"][ref[3].name]
                fields.append(F["field"](ref, "import", q, ref[3].name))
            else:
                control = earlier["wrong_binding"]
                require(control != chosen, "negative control")
                controls.update((v, ref[0], q) for q in {*eligible, control} if q != chosen)
                field = F["field"](ref, "GOT", chosen, dict(helper=p.got[chosen], aliases=eligible[chosen]))
                field["basis"] = "nearest" if near == chosen else "whole-body trial"
                fields.append(field)
        predicted[v] = fields, []
    require(len(facts["nearest_exact"]) == 9 and len(facts["finite_only"]) == 150, "placement split")
    corroborate(p, args.prior / PEER, PRIOR, facts, compiled, 132)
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
