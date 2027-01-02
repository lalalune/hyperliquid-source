"""Reconcile Wave 12 tree destructor calls against original and rejected placements."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-deque-link/rebuild.py"))
M, D, G, Y, S, T, F, digest, read, require = (
    C[k] for k in ("M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
DROP = "RE-002-node115-btree-drop-placement"
STAMPS = {
    "rebuild.py": "946529985ec41936fad49e521b9b90c6c4a5279c7cb9aad8439d3c9a57ed7594",
    "finite-code.bin": "f3229c92a10df96384e2887bba602d74ec0079dd674c7e0781cb61a06f4fa49f",
    "finite-comparison.json": "d515f5cc67e2be85d5eb54440e6e7edd175d313c67da14b82c8ec2d26e104e4d",
}


def replay(path, stamps, generate):
    script = path / "rebuild.py"
    require(digest(script.read_bytes()) == stamps["rebuild.py"], "earlier script")
    pack = runpy.run_path(str(script))
    results = generate(pack)
    require(set(results) == set(stamps) - {"rebuild.py"}, "replayed outputs")
    for name, data in results.items():
        require(digest(data) == stamps[name] and data == (path / name).read_bytes(),
                "previous output " + name)
    return pack, results


def symbols(p, deps):
    files = sorted(x for x in sorted(deps.glob("hl_w12_coll_bin-*.hl_w12*.rcgu.o")))
    p.symbols, _ = T["objects"](files)


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    U, prior = replay(args.prior / DROP, STAMPS,
                      lambda u: u["generate"](args.prior.resolve(), args.build.resolve(), "gcc"))
    reference = json.loads(prior["finite-comparison.json"])
    earlier = {int(r["id"].rsplit("-", 1)[1], 16): r for r in reference["records"]}
    require(len(earlier) == 292 and reference["target_sha256"] == S["TARGET"], "tree destructor archive")
    facts.update(inputs={DROP: STAMPS}, fixed=reference["fixed_bindings"], nearest_exact=[], finite_only=[],
                 local_misses=reference["local_misses"], iterators=reference["iterators"],
                 nested_candidates=reference["nested_candidates"])
    rows, raw = C["census"](p, args, facts, lambda r: r["start"] in earlier)
    require(len(rows) == 270, "current partial tree destructors")
    symbols(p, args.build)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        prev = earlier[v]
        symbol = r["source_symbol"]
        group, hits = G["section"](p, *p.symbols[symbol])
        C["register"](p, facts, r, raw, group, hits)
        obj, t, code, refs = group
        key = digest(code)
        require(prev["source_sha256"] == key and prev["source_symbol"] == symbol, "same source member")
        compiled[key] = group
        method, = {s for _, _, _, s in prev["fields"] if s != U["FREE"]}
        family = "iterators" if method.startswith(U["NEXT"]) else "nested_candidates"
        choices = sorted(map(int, facts[family]))
        nearest = min(choices, key=lambda q: (abs(q-v), q))
        sequence = sha256()
        matches = []
        for index, q in enumerate(choices):
            trial = U["place"](code, prev["fields"], v, {method: q, U["FREE"]: facts["fixed"][U["FREE"]]})
            value = sha256(trial).digest()
            sequence.update(value)
            if q == nearest:
                first = value.hex()
            if value.hex() == r["target_body_sha256"]:
                matches.append((index, q, trial))
        (index, chosen, linked), = matches
        offset = prev["offset"]
        require(prev["binding"] == chosen and prev["candidates"] == len(choices) and
                linked == prior["finite-code.bin"][offset:offset+len(code)], "finite trial")
        (facts["nearest_exact"] if chosen == nearest else facts["finite_only"]).append(v)
        facts["trials"][v] = dict(family=family, count=len(choices), nearest=nearest, prediction_sha256=first,
                                  previous=prev, sequence_sha256=sequence.hexdigest(), index=index, selected=chosen)
        fields = []
        for ref, (j, k, a, name) in zip(refs, prev["fields"], strict=True):
            require(ref[:3] == (j, k, a), "same reference")
            if name == U["FREE"]:
                fields.append(F["field"](ref, "import", facts["fixed"][name], name))
                continue
            require(name == method and prev["wrong_binding"] != chosen, "same helper")
            controls.add((v, j, prev["wrong_binding"]))
            if nearest != chosen:
                controls.add((v, j, nearest))
            entry = F["field"](ref, "callee", chosen, dict(method=method, candidates=family))
            entry["basis"] = "nearest" if nearest == chosen else "whole-body trial"
            fields.append(entry)
        predicted[v] = fields, []
    C["corroborate"](p, args.prior / C["PEER"], C["PRIOR"], facts, compiled, 45)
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
