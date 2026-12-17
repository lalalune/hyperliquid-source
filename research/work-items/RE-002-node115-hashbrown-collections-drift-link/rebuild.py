"""Reconcile both finite driftsort_main passes with the independent field study."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-drop-link/rebuild.py"))
C, M, D, G, Y, S, T, F, digest, read, require = (
    B[k] for k in ("C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
MAIN = "RE-002-node115-driftsort-main-placement"
CLEAN = "RE-002-node115-driftsort-cleanup-link"
FIELDS = "RE-002-node115-driftsort-fields"
MAIN_HASHES = {
    "rebuild.py": "046f6e3e3ab6647c06b34baa8af87fc31efbd5cb362115b2ce085d8393d645c9",
    "finite-code.bin": "336841a02e9de2f9fd2fb49aab89095b1caba90c4ce975aec7d706221a91f110",
    "finite-comparison.json": "0ff687ddb06ed57fafe65f28257c6e4c7756a5957f213ef147dc2988bc9eb69f",
}
FIELD_HASHES = {
    "rebuild.py": "5eb7ab6d1986547c38e663046e7b63a5fde9f9b63d265e35106243b6491187b6",
    "placed.bin": "f55a636f10ddab66e97515825f610ff91e7d3a8f38eb8ec037f68b7a739e25d9",
    "rejected.bin": "b5f851d099258681383142021e6e10189b4cdfd5feeb63d0635d3d52f0a55538",
    "comparison.json": "4c7521c4fae38db869a34c09ec7fdbf3247fe701c409bcf9444d9060beb7fdb9",
    "previous.json": "75d308e1d1260344e4da199dbfab4340856eea66bdee9690cac433e700386d4d",
}
CLEAN_HASHES = {
    "rebuild.py": "cc6d55bda7f0d3692468dd2a3812d0d9caa0d1be099792bd3aeddcbfc606cd0d",
    "finite-code.bin": "2c9107f1dd28faa0593251852d1b5a1ec6927789620d9da88baecce2ea812ca0",
    "finite-comparison.json": "4f5b6a9a65806a6207d03320923f66a04d4689c8188f7b64be36c1f79eba38e8",
}


def cleanup(args, Z, main, all_rows):
    # Reconstruct all 244 original Wave 12 exclusions. Keep Wave 20
    # rows outside the helper scan and outside the measured set.
    path = args.prior / CLEAN
    files = {f: (path / f).read_bytes() for f in CLEAN_HASHES}
    require({f: digest(data) for f, data in files.items()} == CLEAN_HASHES, "cleanup report")
    previous = json.loads(files["finite-comparison.json"])
    deps = args.build.resolve()
    sections = Z["D"]["templates"](deps, all_rows)
    pending = {r["id"] for r in main["excluded"]}
    rows = {r["start"]: (r, r, "collection", sections) for r in all_rows if r["id"] in pending}
    docs, wave = Z["W"]["inputs"](args.prior.resolve())
    excluded = {r["start"] for r in all_rows} | {
        w["start"] for band, w, r, *_ in wave
        if band == "b" and r["source_symbol"].startswith(Z["D"]["MAIN"])}
    require(len(rows) == len(pending) == 244 and len(excluded) == 601 and docs == previous["inputs"],
            "original exclusions")
    node = Z["S"]["NODE"].read_bytes()
    wrapper = Z["A"]["rallocx_wrapper"](deps, "gcc")
    fixed, alloc, slots, frames, body, reader = Z["V"]["target"](node, wrapper)
    fixed.update(Z["R"]["panic_bindings"](slots, reader))
    require(fixed == main["fixed_bindings"] and digest(wrapper) == previous["wrapper_sha256"], "fixed slots")
    u = Z["U"]
    anchors = u["anchor_table"](*(json.loads((u[n] / "census.json").read_bytes()) for n in ("STD", "THIN")))
    resolver = u["Resolver"](node, anchors, reader, fixed["_Unwind_Resume"])
    panic = Z["P"]["PANIC"]
    fixed[panic], = resolver.slots[resolver.verify_anchor(panic)]
    require(fixed == previous["fixed_bindings"], "panic slot")

    def outside(q):
        require(q not in excluded, "held-out helper")
        return body(q)

    with tempfile.TemporaryDirectory() as tmp:
        pairs, extra = Z["pairs_from_neighbors"](Path(tmp), main, frames, outside, slots, excluded)
        drops, nested = Z["releases"](Path(tmp), frames, outside, excluded, rows, fixed[Z["FREE"]])
    records, code, strict = Z["compare"](rows, pairs, drops, nested, fixed, outside, reader, frames)
    for tag, result in (("additional_sort_candidates", extra), ("drops", drops), ("nested", nested)):
        require(json.loads(json.dumps(result)) == previous[tag], "all helper candidates " + tag)
    require(json.loads(json.dumps(strict["collection"])) == previous["strict_drift"]["collection"],
            "strict drift matches")
    # Historical offsets also count interleaved Wave 20 bodies.
    old = {r["id"]: r for r in previous["records"] if r["profile"] == "collection"}
    require(len(records) == len(old) == 244, "complete cleanup set")
    for now in json.loads(json.dumps(records)):
        then = old[now["id"]]
        i, j, n = now["offset"], then["offset"], now["length"]
        require(dict(now, offset=j) == then and code[i:i+n] == files["finite-code.bin"][j:j+n],
                "collection cleanup trial " + now["id"])
    return json.loads(json.dumps(records)), fixed, pairs

def prior(p, facts, archived, originals, prev, r):
    v, n = r["start"], r["bytes"]
    reg = p.reg[v]
    pointer = reg["prior_candidate"]
    index, = pointer["pointer"]
    src, old = reg["source"], originals[index]
    require(pointer["path"].endswith(FIELDS + "/previous.json") and old["id"] == reg["id"] == prev["id"]
            and old["source"]["body_sha256"] == prev["unlinked_sha256"] == r["source_body_sha256"]
            and old["source"]["offset"] == r["source_body_offset"] and
            old["target_body_sha256"] == r["target_body_sha256"] == prev["target_body_sha256"],
            "unlinked pointer")
    off = src["offset"]
    data = archived["placed.bin"][off:off+n]
    native = read(p.text, v, n)
    require(src["path"].endswith(FIELDS + "/placed.bin") and prev["source_offset"] == off and
            digest(data) == src["body_sha256"] == prev["source_body_sha256"] and
            prev["differences"] == [i for i, b in enumerate(data) if b != native[i]], "partial replay")
    if "rejected_offset" in prev:
        i = prev["rejected_offset"]
        rejected = archived["rejected.bin"][i:i+n]
        pos, = [j for j, _, _, name in prev["fields"] if "5drift4sort" in name]
        require(digest(rejected) == prev["rejected_sha256"] and
                prev["rejected_indices"] == [j for j in range(pos, pos+4) if rejected[j] != native[j]],
                "rejected replay")
    facts["prior_substitutions"].append(dict(prev, before_raw_equal_bytes=r["raw_equal_bytes"],
                                              raw_equal_bytes=n-len(prev["differences"])))


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    main_pack, first = B["replay"](args.prior / MAIN, MAIN_HASHES,
                                  lambda u: u["generate"](args.build.resolve(), "gcc"))
    fields_pack, archives = B["replay"](args.prior / FIELDS, FIELD_HASHES,
        lambda u: u["rebuild"](args.build.resolve(), "gcc", args.previous.read_bytes()))
    main = json.loads(first["finite-comparison.json"])
    previous = json.loads(archives["comparison.json"])
    previous_rows = {r["start"]: r for r in previous["records"]}
    originals = json.loads(archives["previous.json"])
    facts.update(inputs={MAIN: MAIN_HASHES, CLEAN: CLEAN_HASHES, FIELDS: FIELD_HASHES},
                 finite_only=[], nearest_exact=[], previous_registry_sha256=fields_pack["BASE"])
    rows, raw = C["census"](p, args, facts, lambda r: r["source_symbol"].startswith(main_pack["MAIN"]))
    all_rows = [r for r in json.loads((args.prior / C["COLL"] / "census.json").read_bytes())["windows"]
                if r["source_symbol"].startswith(main_pack["MAIN"])]
    tcp = args.prior / "RE-002-node115-tcp-traffic-order-link"
    code = (tcp / "linked-code.bin").read_bytes()
    report = (tcp / "linked-comparison.json").read_bytes()
    require(digest(code) == "a5230cedd5f6273705e6721311cb07a4238d6a06b715ab001d1f7575ccb347db" and
            digest(report) == "cf6f4b09a55f5115645b23abf5755b7b1a18a167f0f147bb9238f05fe8b9280c", "TCP replay")
    done, = [r for r in json.loads(report)["records"] if r["start"] == 0x476c990]
    v, i, n = done["start"], done["offset"], done["length"]
    require(done["sha256"] == rows[v]["target_body_sha256"] and
            code[i:i+n] == read(p.text, v, n), "already resolved after baseline")
    rows.pop(v)
    facts["excluded"].append(v)
    require(len(rows) == 445 and len(all_rows) == 464, "all partial drift wrappers")
    clean, fixed, pairs = cleanup(args, fields_pack["Z"], main, all_rows)
    solved = {r["id"]: r for r in main["records"] + clean}
    require(len(solved) == 464, "two complementary finite passes")
    facts.update(sort_candidates=sorted(pairs), fixed=fixed)
    B["symbols"](p, args.build)
    compiled, predicted, controls = {}, {}, set()
    for v, r in rows.items():
        history = previous_rows[v]
        prior(p, facts, archives, originals, history, r)
        group, hits = G["section"](p, *p.symbols[r["source_symbol"]])
        C["register"](p, facts, r, raw, group, hits)
        compiled[digest(group[2])] = group
        old = solved[r["id"]]
        require(old["fields"] == history["fields"] and old["source_sha256"] == r["source_body_sha256"],
                "consistent wrapper fields")
        drift, = [name for _, _, _, name in old["fields"] if name.startswith(main_pack["S"]["DRIFT"])]
        if "profile" in old:
            chosen = old["binding"]
            near = old["nearest"]
            count = old["candidate_count"]
            origin = CLEAN
        else:
            chosen = {drift: old["binding"]}
            choices = [q for q in main["sort_pairs"] if abs(int(q)-v) < 1 << 24]
            near = {drift: min(map(int, choices), key=lambda q: (abs(q-v), q))}
            count = old["candidates"]
            require(count == len(choices), "complete drift pool")
            origin = MAIN
        require(old["sha256"] == r["target_body_sha256"] and all(
                {**fixed, **chosen}[name] == q for name, q in history["bindings"].items()), "confirmed fields")
        (facts["nearest_exact"] if near == chosen else facts["finite_only"]).append(v)
        facts["trials"][v] = dict(report=origin, count=count, nearest=near, selected=chosen,
                                  strict=old.get("strict_match", old.get("strict_drift_match")),
                                  wrong_binding=old["wrong_binding"], previous=history["predicted"])
        links = []
        for ref, (j, k, add, name) in zip(group[3], old["fields"], strict=True):
            require(ref[:3] == (j, k, add), "compiler reference")
            if name in fixed:
                q = fixed[name]
                link = F["field"](ref, "GOT" if k == 9 else "import", q, name)
            else:
                q = chosen[name]
                link = F["field"](ref, "callee", q, name)
                link["basis"] = "nearest" if near == chosen else "whole-body trial"
                if name == drift:
                    controls.add((v, j, old["wrong_binding"]))
                if near[name] != q:
                    controls.add((v, j, near[name]))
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
