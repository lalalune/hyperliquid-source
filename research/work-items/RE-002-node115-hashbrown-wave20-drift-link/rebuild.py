"""Rebuild the Wave 20 B subset of the complete finite drift cleanup trials."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-deque-link/rebuild.py"))
Z = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-drift-link/rebuild.py"))
I, M, G, S, F, digest, read, require = (
    W[k] for k in ("I", "M", "G", "S", "F", "digest", "read", "require")
)


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], strict=[], nearest=[])
    rows, raw = W["census"](p, args, facts,
        lambda r: r["family"] == "core::slice::sort::stable::driftsort_main", 137)
    compiled, predicted, controls, groups = {}, {}, set(), {}
    for profile in ("release", "o2"):
        groups.update(W["load"](p, args.build, profile, raw, rows, facts, compiled))
    require(groups.keys() == rows.keys(), "both profiles")
    W["corroborate"](p, args.prior / W["PEER"], W["PRIOR"], facts, compiled, 123)

    # Explicitly replay every earlier trial with both the Wave 12 and Wave 20
    # compiler inputs. Only the 137 Wave 20 B callers are measured below.
    path = args.prior / Z["CLEAN"]
    require(digest((path / "rebuild.py").read_bytes()) == Z["CLEAN_HASHES"]["rebuild.py"], "cleanup script")
    previous = (args.prior / Z["MAIN"] / "finite-comparison.json").read_bytes()
    require(digest(previous) == Z["MAIN_HASHES"]["finite-comparison.json"], "prior sort pairs")
    old = runpy.run_path(str(path / "rebuild.py"))
    data = old["generate"](args.prior.resolve(), args.deps.resolve(),
                           args.build.resolve() / "x86_64-unknown-linux-gnu", "gcc")
    for name, blob in data.items():
        require(blob == (path / name).read_bytes() and digest(blob) == Z["CLEAN_HASHES"][name], "prior " + name)
    prior = json.loads(data["finite-comparison.json"])
    records = {r["id"]: r for r in prior["records"] if r["profile"] != "collection"}
    require(len(records) == len(groups) and len(prior["records"]) == 381, "original cohort")
    facts["inputs"].update({Z["CLEAN"]: Z["CLEAN_HASHES"], Z["MAIN"]: digest(previous)})
    fixed = prior["fixed_bindings"]
    pairs = sorted({int(v) for v in json.loads(previous)["sort_pairs"]} |
                   {int(v) for v in prior["additional_sort_candidates"]})
    facts.update(pairs=pairs, allocator=prior["allocator_helpers"])
    for v, group in groups.items():
        r = records[p.rows[v]["id"]]
        obj, t, code, refs = group
        fields = [(j, k, a, s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text."))
                  for j, k, a, s in refs]
        require(r["profile"] == rows[v]["profiles"][0] and r["source_sha256"] == digest(code)
                and [list(f) for f in fields] == r["fields"], "same compiler fields")
        drift, = {name for _, _, _, name in fields} - fixed.keys()
        require(drift.startswith(old["S"]["DRIFT"]), "single drift helper")
        candidates = [q for q in pairs if abs(q-v) < 1 << 24]
        require(len(candidates) == r["candidate_count"] and r["cleanup_layouts"] == 1, "same pool")
        nearest = min(candidates, key=lambda q: abs(q-v))
        require(r["nearest"] == {drift: nearest}, "nearest trial")
        choices = {drift: [nearest] + [q for q in candidates if q != nearest]}
        native = read(p.text, v, len(code))
        common = {name: fixed[name] for _, _, _, name in fields if name != drift}
        chosen, log = I["solve"](v, code, fields, common, choices, native)
        off = r["offset"]
        require(chosen == r["binding"] and digest(native) == r["sha256"] and
                native == data["finite-code.bin"][off:off+len(code)] and
                r["wrong_binding_mismatches"] and r["wrong_allocator_mismatches"] and
                bool(r["nearest_mismatches"]) == bool(log["baseline_bits"]), "earlier outcomes")
        (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        if r["strict_drift_match"]:
            facts["strict"].append(v)
        facts["trials"][v] = dict(log, prior=r)
        links = []
        for ref, (j, k, a, name) in zip(refs, fields, strict=True):
            if name == drift:
                q = chosen[name]
                link = F["field"](ref, "callee", q, dict(pool="pairs", range_bytes=1 << 24, first=nearest))
                link["basis"] = "whole-body trial"
                controls.add((v, j, r["wrong_binding"]))
            else:
                q = fixed[name]
                link = F["field"](ref, "import", q, name)
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
