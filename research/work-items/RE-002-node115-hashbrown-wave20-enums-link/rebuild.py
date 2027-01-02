"""Rebuild Wave 20 B map and deque variant destructors from release CGUs."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-deque-link/rebuild.py"))
I, J, M, G, Y, S, F, digest, read, require = (
    W[k] for k in ("I", "J", "M", "G", "Y", "S", "F", "digest", "read", "require")
)


def include(r):
    n = r["source_symbol"]
    return r["family"] == "other sysroot" or any(
        part in n for part in ("MapOrDeque", "DequeOrMap", "drop_in_place$LT$$LT$"))


def family(name):
    if "dying_next" in name:
        return "next"
    if "drop_in_place" not in name and "Drop$GT$4drop" in name:
        if "btree" in name:
            return "tree"
        if "vec_deque" in name:
            return "deque"


def families(p, guard, facts):
    order = sorted(p.frames)
    rank = {v: i for i, v in enumerate(order)}
    result = {}
    facts.update(registered={}, neighbors={})
    for key in ("tree", "deque", "next"):
        sites = {q for q, r in p.reg.items() if family(r["label"]) == key}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "family body")
        facts["registered"][key] = sorted(sites)
        extra = {}
        if key != "next":
            heads = {read(p.text, q, 6) for q in sites - guard}
            near = {order[i] for q in sites - guard
                    for i in range(max(0, rank[q]-16), min(len(order), rank[q]+17))}
            for q in sorted(near-sites-guard):
                n = p.frames[q]-q
                if 40 <= n <= 1024 and read(p.text, q, 6) in heads:
                    extra[q] = dict(length=n, sha256=digest(read(p.text, q, n)))
        facts["neighbors"][key] = extra
        result[key] = sorted(sites | extra.keys())
    return result


def plans(p, v, group, table, families):
    obj, _, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        key = family(name)
        try:
            candidates, role, proof = J["options"](p, obj, ref, table)
        except ValueError as error:
            require(str(error) == "compiler callee" and key and k in (4, 9), "missing compatible compiler match")
            x, y = p.resolve(obj, s)
            helper = x.get_section(y["st_shndx"]).data()
            candidates, role = [], "callee" if k == 4 else "GOT"
            proof = dict(candidates=[], compiler=digest(helper), size=len(helper))
        if key:
            require(k in (4, 9), "external call")
            registered = set(families[key])
            if k == 9:
                registered = {slot for slot, q in p.got.items() if q in registered}
            proof = dict(family=key, compiler_proof=proof, compiler_candidates=list(candidates))
            candidates = list(candidates) + sorted(registered - set(candidates),
                key=lambda q: (abs((p.got[q] if k == 9 else q)-v), q))
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options " + name)
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


STAMPS = {
    "enum-link": {
        "rebuild.py": "ad5b6e167c0635e2af4863f20939ee49db9a36b66e5fe4ad5d541a53d86e3200",
        "linked-code.bin": "68059b073617916d2c85f3c8ed0f11ae9c42fb492c3e6b7f82e89ab504cdcedc",
        "linked-comparison.json": "ceae9b677746cc1f83444151d21f2145b03893bbe06ce233e7d7ef974f021a43",
        "finite-code.bin": "3080cf4679cf018cdc11655be35d165cd78a5827910b16af8824e2cf6d528f7c",
        "finite-comparison.json": "583096ffcf8ea34ccde9d6b819fca9fb0d9736914809d969bed8ca14f69f7a61"
    },
    "enum-pair-link": {
        "rebuild.py": "381ca63afc4845c8fca40b693dbf31ea896fcf593cf9386bfdb620db760b812a",
        "linked-code.bin": "02c78fcff15e4153e51858b6f9e7811ee4cbdbfb4b62f0b35f840d2070a0e850",
        "linked-comparison.json": "1da2fdf84ebd576608d427b883e9eb4f7a889b2d179df1d5a55cd54c5eb63de8",
        "finite-code.bin": "e0a92e32203113726683b0b05dab3883d1d6b1613ffb373b4dc1650fd4dca657",
        "finite-comparison.json": "01618f7051069e8fd64594cff62b71babb0e70d5591f2d9f7e286ba66048487e"
    },
    "iterator-owner-link": {
        "rebuild.py": "d2207d073c0fa05bab5276e611cd1cd5fc8420b52326a7014f0bdd89639b8c06",
        "linked-code.bin": "5fd594eb43c829d6566539a3c6fb1b933ab1a5a8c6f0f876735f9c0ae9ccdd13",
        "linked-comparison.json": "59fa05a7fe9f7508c7113ef83c3ff82d0302e3940500a4e385489ed393cefe59",
        "finite-code.bin": "e3d174bb1ad98b0b70b044b5176857c02d2438e17baf77bf9bd67a3074908ad0",
        "finite-comparison.json": "af5a22145032068fbf0f123b71734cee612aeeb8e626e34ec901873301e1f423"
    },
    "deque-link": {
        "rebuild.py": "b17062a211e7b37742be9be910aa071f3e6e2228a94a511849dc4061640e3faf",
        "layouts.rs": "a6ad636958eb0f21ae6b4ff3a9d45123ccaec5aa3f15d1e8f7fa2a9b6ba24527",
        "linked-code.bin": "6680914834d3aa395fda3b83f330daa7ef870fafbe02477750ac0b9512f6bfaa",
        "linked-comparison.json": "0f7205164b3f86458bdaa9802e15567b21ba2d76cc63e2a0822a5635609c52d3",
        "finite-code.bin": "410a5a5e823685ade36ea8a54b5128558772deb1347bdaf0b9d9eef38311cce1",
        "finite-comparison.json": "0b47f58afa12b481691b95b0c99e7b5646ed202596048d666ec8394757396740"
    },
    "clone-growth-link": {
        "rebuild.py": "5151580f521f75defd8089aac4f7fe88f8ffbab621174c7aa082a59fd1e38003",
        "linked-code.bin": "f8c531bd8ac31d3e8d44678cde1db1eb7010ee249b4193fd4e7ad6bb8e45c7f0",
        "linked-comparison.json": "6a7b487089d17bf6b27f4526e1e2da91c5c8ca003762ad130e7b25f372160997",
        "finite-code.bin": "6689e23fea93c11c774761c1765273c8e3f35c3789cb860993e7e95e7c4506b2",
        "finite-comparison.json": "3f11770d40fd1de02b71b2c218fd8ba526c676adfc71dcc67be07634f476c98b"
    },
    "shrink-placement": {
        "rebuild.py": "738c189d6ebe38299be5903ec9448c5e6ea40a9b40165abadc91654159a474c6",
        "finite-code.bin": "07160b5da955f30da4f62e80d5f706ade16d88ec7508bb4de248989abe6f4cca",
        "finite-comparison.json": "7c0f9c09a32461503560b034c3b43d5b7eaf6d8629f03674d894d024498da611"
    }
}
OUTSIDE = {"generics": "468eb627b5cdd9e180b15218d20259e1e4259a7069af499bda26a8612498a36a",
           "deque": "a776a9d64d702d5c7f4e51b21a730028efe13b69720ee1cdf014a26ea57faf8a"}


def replay(args, suffix, stamps):
    path = args.prior / ("RE-002-node115-wave20-" + suffix)
    files = {name: (path / name).read_bytes() for name in stamps}
    require({name: digest(blob) for name, blob in files.items()} == stamps, "prior files " + suffix)
    prior = runpy.run_path(str(path / "rebuild.py"))
    deps = args.build / "x86_64-unknown-linux-gnu/release/deps"
    # The shared release cache also contains independent builds of the
    # allocator. Expose only the lockfile harness build to the older replay.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "deps").symlink_to(deps.resolve())
        (root / "build").mkdir()
        selected = deps.parent / "build/tikv-jemalloc-sys-5097cf4b8d5b31e4"
        if not selected.is_dir():
            selected, = sorted(deps.parent.glob("build/tikv-jemalloc-sys-*/out/build"))
            selected = selected.parents[1]
        (root / "build" / selected.name).symlink_to(selected.resolve())
        generated = prior["generate"](args.prior.resolve(), root / "deps", "gcc")
    require(all(data == files[name] for name, data in generated.items()) and len(generated) == 4,
            "prior replay " + suffix)
    return generated


def previous(p, args, facts):
    ids = {r["id"]: v for v, r in p.rows.items()}
    repeated = set()
    facts["earlier"] = {}
    for suffix, count in (("enum-link", 91), ("enum-pair-link", 69), ("iterator-owner-link", 11)):
        files = replay(args, suffix, STAMPS[suffix])
        linked = json.loads(files["linked-comparison.json"])
        earlier = json.loads(files["finite-comparison.json"])
        matching = [r for r in earlier["records"] if r["id"] in ids]
        require(len(matching) == count and not any(r["id"] in ids for r in linked["records"]), "earlier roles")
        for r in matching:
            v = ids[r["id"]]
            off = r["offset"]
            code = files["finite-code.bin"][off:off+r["length"]]
            require(v not in repeated and digest(code) == p.rows[v]["target_body_sha256"] and
                    r["source_sha256"] == p.rows[v]["source"]["body_sha256"] and
                    r["wrong_binding_mismatches"] and
                    code == read(p.text, v, len(code)), "prior finite selection")
            repeated.add(v)
        facts["earlier"][suffix] = [r["id"] for r in matching]
        if suffix == "enum-link":
            failed = [r for r in linked["failed_predictions"] if r["id"] in ids]
            require(len(failed) == 8, "prior failed predictions")
            facts["earlier_failed"] = failed
    require(len(repeated) == 171, "disjoint finite groups")
    facts["inputs"]["previous"] = STAMPS

    # Reconcile prior finite-only archives with two earlier Wave 20
    # callers' packets. These outside methods get no additional credit.
    facts["inputs"]["outside"] = OUTSIDE
    for packet, suffix, count in (("generics", "deque-link", 105), ("deque", "clone-growth-link", 33),
                                  ("deque", "shrink-placement", 199)):
        newer = PACKET.parent / ("RE-002-node115-hashbrown-wave20-" + packet + "-link")
        listing = (newer / "linked-comparison.json").read_bytes()
        require(digest(listing) == OUTSIDE[packet], "outside report")
        archive = (newer / "linked-code.bin").read_bytes()
        current = {r["id"]: r for r in json.loads(listing)["records"]}
        path = args.prior / ("RE-002-node115-wave20-" + suffix)
        prior = {f: (path / f).read_bytes() for f in STAMPS[suffix]}
        require({f: digest(data) for f, data in prior.items()} == STAMPS[suffix], "outside prior")
        records = json.loads(prior["finite-comparison.json"])["records"]
        selected = [r for r in records if r["id"] in current]
        require(len(selected) == count, "outside trials")
        for r in selected:
            row = current[r["id"]]
            v, i, j, n = int(r["id"].rsplit("-", 1)[1], 16), r["offset"], row["offset"], r["length"]
            require(v not in p.rows and p.frames[v] == v+n and n == row["length"] and
                    r["source_sha256"] == row["unlinked_sha256"] and r["wrong_binding_mismatches"] and
                    r["before_raw_equal_bytes"] == row["before_raw_equal_bytes"] and
                    prior["finite-code.bin"][i:i+n] == archive[j:j+n] == read(p.text, v, n) and
                    r["sha256"] == row["sha256"] == digest(archive[j:j+n]), "same complete trial")
        facts["earlier"][suffix] = [r["id"] for r in selected]


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[])
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    rows, raw = W["census"](p, args, facts, include, 174)
    compiled, predicted, controls = {}, {}, set()
    groups = W["load"](p, args.build, "release", raw, rows, facts, compiled)
    require(rows.keys() == groups.keys(), "release templates")
    W["corroborate"](p, args.prior / W["PEER"], W["PRIOR"], facts, compiled, 152)
    domains = families(p, rows.keys(), facts)
    by_site = {v: plans(p, v, group, table, domains) for v, group in groups.items()}
    for v, group in groups.items():
        common, choices, fields, labels, support = by_site[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = log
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
    previous(p, args, facts)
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
