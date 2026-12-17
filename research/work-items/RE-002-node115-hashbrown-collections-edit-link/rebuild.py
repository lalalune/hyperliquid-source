"""Recheck finite Wave 12 B-tree insertions, removals and balancing helpers."""
import argparse
from itertools import product
import json
import struct
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


K = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-clone-link/rebuild.py"))
STAMPS = {
    "entry": {
        "rebuild.py": "358862d40d901f7d1ad5c5d9821a1414db7ff311420bdf2c9f0813730ebc8ad2",
        "linked-code.bin": "6e0b37af7cab2eb18adf07acaa910a6ed5c03aeba6b98507b05a78070f9cc8a2",
        "linked-comparison.json": "3617d718cd4e57dad966c9033f3e7b2ad56666c6b63cdd5d51c04abd9ff3f853",
        "finite-code.bin": "09785c6c7ca3e325f3d93f1cdfaa1c8935ee3828ee19588247a4487921bc8f3b",
        "finite-comparison.json": "8b9e5ffb47d4470a7c912c1361d3f86472a926551c45d6ef3a352ad90b5becad"
    },
    "insert-layout": {
        "rebuild.py": "d4348312f55f27e46162bc2ef493c414a2b696b86b3a080e34a45802b5c74787",
        "linked-code.bin": "39603c013bd88e234f6b7e722da2928525da49d052f3f1d810615f0e8f468b97",
        "linked-comparison.json": "a8c5941981f713c7f3f2fadb4121dc3d46f68c134727d0918cf49df5cfc42ce7",
        "finite-code.bin": "0af5a8af6cd58946abfa4d767beca37da335ffe69decc4a2efbb9ebf46e76e09",
        "finite-comparison.json": "eaff837771bfc3b8b37fee1e852b881476923ea12950cbeb7a3b3adf14c14f4b"
    },
    "remove": {
        "rebuild.py": "0aeb360880fe85696d13a7e46e39edcaa6e04574f5b3ecbf72a00c21e2a4f27a",
        "linked-code.bin": "6c4771e2681713f36ed0235fbb2201786190726776ea16dd313784ade26c0ea5",
        "linked-comparison.json": "09e4c21eafff234288a5ad61c6a2d827e67152b15cc558fb928d87dae4cff67c",
        "finite-code.bin": "e558f17fbbba01edc96426d3cf66d30aca43319cc4f64cb594b3a909d49cbd12",
        "finite-comparison.json": "457687aae1466893b5ef5f0353488db507419dd86f29b00ae18cbaeca7a52875"
    },
    "map-remove": {
        "rebuild.py": "a94dbca6935a729cdf4f35a688ae3b044c7416278ec44c4134d090275d0b9edb",
        "linked-code.bin": "e0b438000f8982aae5afa123e6bf692093a6a3e781cb6c854fdd603a93f7f300",
        "linked-comparison.json": "924f5ca6ed66e01ed42b5479d36d9d7c6e31dcd3f9f5756125c09e57a86357f3",
        "finite-code.bin": "9f7f22307d7e9fc5d52100973d8ecd526bf8ed93d8cc2d35011a1e3298ceb1e0",
        "finite-comparison.json": "63eff46888b58b3bdf93346f3514f3c7b5bf88e98ae62a19eed5cb39bfcd369c"
    },
    "leaf": {
        "rebuild.py": "c711435c691f4ed5e28f580da76597f65d5a4ba2de84c54e514c5e2de88fa8d7",
        "linked-code.bin": "05ea9c1c591689d2a95e29dcbfed6c8ea93bae247494ca5d16b11b31aff50cdc",
        "linked-comparison.json": "ad554e67b404cb523ddafcd6b9d8a8b2748711311d502350f90b69cea615d24d",
        "finite-code.bin": "6fad9d221733da31e7f08f1dba571ed2f4d2b40a566110dcde50c7d1e74d5cf9",
        "finite-comparison.json": "b5551db8c2434e9ed4a14b0c30c1c5b5ec2757503e33e6648487fdca7bb6add7"
    }
}


def replay(args, facts):
    plans = {}
    for label, stamps in STAMPS.items():
        packet = args.prior / f"RE-002-node115-btree-{label}-link"

        def generate(u):
            inputs = args.objects.resolve(), args.build.resolve(), args.overlay
            if label == "leaf":
                module = runpy.run_path(str(args.prior / "RE-002-node115-btree-bulk-link/rebuild.py"))
                return module["generate"](packet.resolve(), *inputs, "gcc")
            return u["generate"](*inputs) if label == "remove" else u["generate"](*inputs, "gcc")

        _, prior = B["replay"](packet, stamps, generate)
        finite = json.loads(prior["finite-comparison.json"])
        outside = json.loads(prior["linked-comparison.json"])
        require(outside["target_sha256"] == finite["target_sha256"] == S["TARGET"], "same target")
        facts["prior_rejections"][label] = {
            mode: {key: doc[key] for key in ("baseline_misses", "failed", "deferred") if key in doc}
            for mode, doc in (("linked", outside), ("finite", finite))}
        for r in finite["records"]:
            if not r["id"].startswith("node115-coll-w12-"):
                continue
            v = int(r["id"].rsplit("-", 1)[1], 16)
            fixed = outside.get("fixed_bindings", {})
            if label == "entry":
                variable = r["helper"].split("/", 1)[1]
                options = {variable: outside["helpers"][r["helper"]]["candidates"]}
                require(len(options[variable]) == r["candidates"], "all entry choices")
                bindings = r["bindings"]
            elif label in ("insert-layout", "remove", "map-remove"):
                variable = {"insert-layout": "helper", "remove": "callee", "map-remove": "callee_sha256"}[label]
                name = r[variable]
                options = {name: list(map(int, r["trials"]))}
                bindings = (r["bindings"] if label == "insert-layout" else
                            {**fixed, **r.get("data", {}), name: r["binding"]})
            else:
                options = {name: outside["helpers"][key]["candidates"] for name, key in r["helpers"].items()}
                bindings = {**fixed, **outside["addresses"][str(r["cluster"])], **r["bindings"]}
            i, n = r["offset"], r["length"]
            require(v not in plans and digest(prior["finite-code.bin"][i:i+n]) == r["sha256"] and
                    any(len(q) > 1 for q in options.values()), "complete finite row")
            plans[v] = label, r, bindings, options
    require(len(plans) == 145, "all collection finite candidates")
    return plans


def corroborate(p, args, facts, compiled):
    packet = "RE-002-node115-btree-strides"
    path = args.prior / packet
    stamps = {
        "linked-comparison.json": "a2cb854268b8ff9d2272bcdd80494913195144b39833582a00bfd54826a20239",
        "linked-code.bin": "9a7adc6b368df9db00ac36dc1a960921934479723f57ab5ff834d0c4a27d0b10",
        "finite-code.bin": "dec1deae390d247d11add71c992441fe9734d15c5b80d8f0181cf58794588aab",
        "unlinked.bin": "0b7094826574ef171636e109b7963f60ac7ee4cb6da42e93874e6d7a2e1a6c56",
    }
    files = {k: (path / k).read_bytes() for k in stamps}
    require({k: digest(data) for k, data in files.items()} == stamps, "strides evidence")
    facts["inputs"][packet] = stamps
    strides = {r["start"]: r for r in json.loads(files["linked-comparison.json"])["records"]
               if r["start"] in p.rows}
    require(set(strides) == {0x35b4b90, 0x4d1ba20}, "strides rows")
    all_rows = p.rows
    p.rows = {v: r for v, r in all_rows.items() if v not in strides}
    C["corroborate"](p, args.prior / C["PEER"], C["PRIOR"], facts, compiled, 48)
    p.rows = all_rows
    for v, old in strides.items():
        r = p.reg[v]
        key = old["source_sha256"]
        src = r["prior_candidate"]["source"]
        _, _, code, refs = compiled[key]
        i, n = old["offset"], old["length"]
        native = read(p.text, v, n)
        require(r["id"] == old["id"] and digest(native) == old["target_sha256"] and
                src["body_sha256"] == key == old["prior_sha256"] and
                src["offset"] == facts["sources"][v]["original_offset"] and
                files["unlinked.bin"][i:i+n] == code and i == r["source"]["offset"] and
                r["source"]["path"].endswith(packet + "/linked-code.bin"), "stride identity")
        ordered = sorted(old["fields"] + old["relocations"], key=lambda f: f["offset"])
        require([ref[:3] for ref in refs] ==
                [(f["offset"], f["kind"], f["addend"]) for f in ordered], "stride field geometry")
        partial = bytearray(code)
        for f in old["fields"]:
            j = f["offset"]
            struct.pack_into("<i", partial, j, f["destination"] + f["addend"] - v - j)
        mismatch = [j for j, b in enumerate(partial) if b != native[j]]
        require(partial == files["linked-code.bin"][i:i+n] and
                digest(partial) == old["sha256"] == r["source"]["body_sha256"] and
                mismatch == old["placed"]["raw_difference_offsets"], "earlier stride partial")
        options = {a["symbol"]: a["candidates"] for a in old["options"]}
        winners = []
        for values, expected in zip(product(*options.values()), old["trials"], strict=True):
            binding = dict(zip(options, values, strict=True))
            trial = partial.copy()
            for f in old["relocations"]:
                j = f["offset"]
                struct.pack_into("<i", trial, j, binding[f["symbol"]] + f["addend"] - v - j)
            diff = [j for j, b in enumerate(trial) if b != native[j]]
            require(dict(destinations=list(values), sha256=digest(trial), differences=diff) == expected,
                    "earlier stride trial")
            if not diff:
                winners.append(trial)
        win, = winners
        a = old["finite_offset"]
        require(win == files["finite-code.bin"][a:a+n], "stride winner")
        facts["prior_substitutions"].append(dict(old, before_raw_equal_bytes=all_rows[v]["original_equal"],
                                                  raw_equal_bytes=n-len(mismatch)))


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(inputs=dict(STAMPS), finite_only=[], nearest_exact=[], prior_rejections={})
    plans = replay(args, facts)
    rows, raw = C["census"](p, args, facts, lambda r: r["start"] in plans)
    counts = {name: sum(plans[v][0] == name for v in rows) for name in STAMPS}
    require(counts == {"entry": 29, "insert-layout": 31, "remove": 30, "map-remove": 8, "leaf": 2},
            "remaining callers")
    B["symbols"](p, args.build)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        label, old, bindings, candidates = plans[v]
        key = old["source_sha256"]
        fields = old["fields"]
        require(old["source_symbol"] == r["source_symbol"] and key == r["source_body_sha256"] and
                old["sha256"] == r["target_body_sha256"], "finite row identity")
        group, hits = K["section"](p, r["source_symbol"], key)
        C["register"](p, facts, r, raw, group, hits)
        compiled[key] = group
        common = {name: bindings[name] for _, _, _, name in fields if name not in candidates}
        order = {name: sorted(qs, key=lambda q: (abs(q-v), q)) for name, qs in candidates.items()}
        chosen, log = I["solve"](v, group[2], fields, common, order, read(p.text, v, len(group[2])))
        require(all(bindings[name] == q for name, q in chosen.items()) and
                all(q in p.frames for qs in order.values() for q in qs), "matching finite assignment")
        (facts["finite_only"] if log["baseline_bits"] else facts["nearest_exact"]).append(v)
        facts["trials"][v] = dict(log, packet=label, prior=old, ordered=order)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            require(ref[:3] == (j, k, a), "compiler field")
            q = bindings[name]
            if name in candidates:
                link = F["field"](ref, "callee", q, name)
                link["basis"] = "nearest" if not log["baseline_bits"] else "whole-body trial"
                for other in candidates[name]:
                    if q != other:
                        controls.add((v, j, other))
            else:
                link = F["field"](ref, "data" if k == 2 else "GOT" if k == 9 else "import", q, name)
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    corroborate(p, args, facts, compiled)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--objects", type=Path, default=Path("work/target"))
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
