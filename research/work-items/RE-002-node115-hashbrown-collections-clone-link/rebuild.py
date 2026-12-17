"""Reconcile the remaining B-tree clone and small sort finite trials."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


CLONE = "RE-002-node115-btree-clone-link"
SORT = "RE-002-node115-sort-reverse-link"
STAMPS = {
    CLONE: {
        "rebuild.py": "fa2f719480b399a59823f53b50b771e7c9407252a8c9ec5573a1d6d403d2675f",
        "linked-code.bin": "f705033d595379bc1e928205d81937fcf4132c82d7f178c3404532339fc9f336",
        "linked-comparison.json": "8a15d1c1ed32bfd31d350f0553c403513cc687585ad6453601951e42ba739ee3",
        "finite-code.bin": "c6229d469c8694889faa55a0c289af7bf875e0ffa480b3e25e716624dad7e05f",
        "finite-comparison.json": "29f6fbcf0ff7935ef60b2c13a18349340117b84d66d533980726b379d22add77",
    },
    SORT: {
        "rebuild.py": "c0ed5d77a486871be9ece4c7c2e3484761fd1c6632eedd3e8edfa0157e48887c",
        "linked-code.bin": "e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca",
        "linked-comparison.json": "699c0ed6ea106af21ce44a4e4443af048fc151647d97914fe4c481d0ee2f73a1",
        "finite-code.bin": "d20f4efec3740c951151f26aacd20fd274f6903c1c7282abe6cc93ff1a588bc6",
        "finite-comparison.json": "1323ee68e051b259c36c5a2c52309ebcabf39ba4b997744a84063ab09fa7755a",
    },
}


def replay(args, facts):
    plans, ids = {}, set()
    for packet, stamps in STAMPS.items():
        _, prior = B["replay"](args.prior / packet, stamps, lambda u: u["generate"](args.build.resolve(), "gcc"))
        finite = json.loads(prior["finite-comparison.json"])
        outside = json.loads(prior["linked-comparison.json"])
        require(outside["target_sha256"] == finite["target_sha256"] == S["TARGET"], "same target")
        fixed = outside["fixed_bindings"]
        if packet == CLONE:
            facts.update(strict_wrapper_misses=finite["strict_wrapper_misses"], clusters=outside["clusters"])
        for r in finite["records"]:
            v = int(r["id"].rsplit("-", 1)[1], 16)
            symbol = r["source_symbol"]
            if packet == CLONE:
                fields = r["fields"]
                helper = r["helper"]
                choices = r["candidates"]
                data = outside["clusters"][str(r["cluster"])]["bindings"]
                key = r["source_sha256"]
            else:
                template = outside["source_templates"][symbol]
                fields = template["fields"]
                helper, = {name for _, _, _, name in fields if name not in fixed}
                choices = outside["helper_candidates"][helper]
                data = {}
                key = template["sha256"]
            i, n = r["offset"], r["length"]
            winning = prior["finite-code.bin"][i:i+n]
            require(v not in plans and digest(winning) == r["sha256"] and len(choices) > 1,
                    "complete finite selection")
            plans[v] = packet, symbol, key, fields, helper, fixed, data, choices, r
            ids.add(r["id"])
    require(len(plans) == len(ids) == 95, "all finite trials")
    return plans, ids


def section(p, symbol, key):
    candidates = [(obj, t) for name, (obj, t) in p.symbols.items()
                  if name.split(".llvm.")[0] == symbol and t["st_info"]["type"] == "STT_FUNC"
                  and digest(obj.get_section(t["st_shndx"]).data()) == key]
    require(len(candidates) == 1, "nonunique compiler symbol " + symbol)
    return G["section"](p, *candidates[0])


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(inputs=dict(STAMPS), finite_only=[], nearest_exact=[])
    plans, ids = replay(args, facts)
    rows, raw = C["census"](p, args, facts, lambda r: r["id"] in ids)
    require(len(rows) == 85 and sum(plans[v][0] == CLONE for v in rows) == 65, "remaining callers")
    B["symbols"](p, args.build)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        packet, symbol, key, fields, helper, fixed, data, choices, old = plans[v]
        require(symbol == r["source_symbol"] and key == r["source_body_sha256"] and
                old["sha256"] == r["target_body_sha256"], "finite row identity")
        group, hits = section(p, symbol, key)
        C["register"](p, facts, r, raw, group, hits)
        compiled[key] = group
        common = {name: {**fixed, **data, symbol: v}[name] for _, _, _, name in fields if name != helper}
        order = sorted(choices, key=lambda q: (abs(q-v), q))
        chosen, log = I["solve"](v, group[2], fields, common, {helper: order}, read(p.text, v, len(group[2])))
        require(chosen[helper] == old["binding"] and all(q in p.frames for q in order), "same finite assignment")
        (facts["finite_only"] if log["baseline_bits"] else facts["nearest_exact"]).append(v)
        facts["trials"][v] = dict(log, packet=packet, prior=old, ordered=order)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            require(ref[:3] == (j, k, a), "compiler field")
            if name == helper:
                q = chosen[name]
                link = F["field"](ref, "callee", q, name)
                link["basis"] = "nearest" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, old["wrong_binding"]))
            else:
                q = common[name]
                role = "self" if name == symbol else "data" if name in data else "GOT" if k == 9 else "import"
                link = F["field"](ref, role, q, name)
                if name in data:
                    other = facts["clusters"][str(old["wrong_cluster"])]["bindings"][name]
                    if q != other:
                        controls.add((v, j, other))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    C["corroborate"](p, args.prior / C["PEER"], C["PRIOR"], facts, compiled, 55)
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
