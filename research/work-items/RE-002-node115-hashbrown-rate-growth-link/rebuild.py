"""Rebuild two unequal-length IP reserve methods and a disjoint 1,341-byte specialization."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rwlock-growth-link/rebuild.py"))
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-transport-inserts-link/rebuild.py"))
Y, U, J, S, T, F, digest, fields, read, require = (
    G[k] for k in ("Y", "U", "J", "S", "T", "F", "digest", "fields", "read", "require")
)
RUST = "901190ed997a2e515388dfc7a3e77a584488755a45fbbf177707fc45831f82c9"
CODEC = "9a7a7180db77fd992148cee1003ba8e29bdaa82a00fb2db0fe63bde9694c2e5d"
CALLERS = "ea063b83ef23882bc3f35fa9a62089e5c5aa59b826493f6f88c68d927799f434"
CGUS = {"abort": "a08c85bcb6c9d53c59e801a7511f5e470fd17ef2f9ad87b2747d3a565325304a",
        "unwind": "3b3b6ea5f7724d8cc34375012338e6515ae1729373f5303cb3b9ba3b0ada5a7f"}


def candidates(p, args, facts, mode):
    build = args.build / mode
    Y["objects"](p, build, "growth", "growth")
    result = {}
    for obj, t in p.symbols.values():
        if t["st_info"]["type"] != "STT_FUNC" or not t.name.startswith("_ZN9hashbrown3raw21RawTable") or \
                "14reserve_rehash17h" not in t.name:
            continue
        require(digest((build / obj.filename).read_bytes()) == CGUS[mode], "rate table CGU")
        group, hits = G["section"](p, obj, t)
        n = len(group[2])
        result[n] = group, hits
        facts[mode][n] = dict(member=obj.filename, name=t.name, size=n, sha256=digest(group[2]),
                              fields=len(group[3]), candidates=hits)
    return result


def previous(p, args, facts):
    rows, raw = Y["archive"](args, I["RATE"], I["RATE_STAMPS"], facts)
    for row in rows:
        v = row["start"]
        if v not in p.rows:
            continue
        src = p.reg[v]["source"]
        i, n = src["offset"], src["length"]
        require(row["end"] == p.frames[v] and row["target_body_sha256"] == p.rows[v]["target_body_sha256"]
                and src["body_sha256"] == row["source_body_sha256"] == digest(raw[i:i+n])
                and row["source_size"] == n != p.frames[v]-v and row["comparison"] is None, "original mismatch")
        facts["prior_substitutions"].append(dict(id=p.reg[v]["id"], va=v, source=src, actual=p.frames[v]-v))
    require(len(facts["prior_substitutions"]) == 2, "two unequal lengths")


def outside_hashes(p, facts):
    # The linked codec bodies supply two distinct key hash addresses
    # and agree on a single out-of-line capacity constructor.
    reserves = G["peer"](p, "codec-reserve", CODEC, lambda v, r: r["length"] == 1296)
    capacity, options = set(), set()
    for v, row in reserves.items():
        cap, h, h2 = [f["destination"] for f in row["fields"] if f["role"] == "callee"]
        require(h == h2, "two hash calls")
        capacity.add(cap)
        options.add(h)
    cap, = capacity
    require(len(options) == 2 and p.frames[cap]-cap == 428 and
            digest(read(p.text, cap, 428)) == p.reg[cap]["target_body_sha256"], "peer methods")
    callers = G["peer"](p, "transport-inserts", CALLERS, lambda v, r: "rateconfig" in r["id"])
    bound = {}
    for fn, row in callers.items():
        indirect, = [f["destination"] for f in row["fields"] if f["role"] == "GOT"]
        key, = [f["destination"] for f in row["fields"] if f["role"] == "hash"]
        v = p.got[indirect]
        if v in p.rows:
            require(key in options and p.slot_for(v) == indirect, "peer rate call")
            bound[v] = dict(va=fn, slot=indirect, hash=key)
    require(len(bound) == 2, "IP pairs")
    duplicate, = set(p.rows).difference(bound)
    slot = p.slot_for(duplicate)
    (fn, site, _), = Y["B"]["users"](p, {slot})
    eligible = [(j, q) for j, q in p.inspect(fn)[0] if q in options and fn+j < site]
    (off, key), = eligible
    bound[duplicate] = dict(va=fn, site=site, slot=slot, hash=key, hash_offset=off)
    require({x["hash"] for x in bound.values()} == options, "two distinct key hashes")
    facts.update(callers=CALLERS, codec=CODEC, bindings=bound, capacity=cap)
    return cap, options, bound


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    require(digest((PACKET / "growth.rs").read_bytes()) == RUST, "probe")
    facts.update(unwind={}, abort={}, compiler=CGUS, source_sha256=RUST, excluded=[])
    negative = candidates(p, args, facts, "unwind")
    groups = candidates(p, args, facts, "abort")
    require(set(negative) == {1443, 1429, 1401} and set(groups) == {1341, 1306, 1296},
            "unwind and abort sizes")
    compiled, controls, predicted = {}, set(), {}
    for n, (group, hits) in sorted(groups.items()):
        for v in hits:
            if n == 1296:
                require(p.reg[v]["target_body_sha256"] == p.reg[v]["source"]["body_sha256"], "earlier codec exact")
                facts["excluded"].append(v)
                continue
            identifier = None if v in p.reg else f"node115-hashbrown-rate-growth-{v:x}"
            G["register"](p, v, group, facts, identifier)
            compiled[digest(group[2])] = group
    require(len(p.rows) == 3 and len(facts["excluded"]) == 2, "growth methods")
    previous(p, args, facts)
    U["outside"](p)
    cap, hashes, bound = outside_hashes(p, facts)
    facts["anonymous"] = Y["anchors"](p)
    for v, row in sorted(p.rows.items()):
        obj, t, raw, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            opts, role, support = Y["options"](p, obj, ref, facts["anonymous"])
            if "hash_one" in s.name:
                source, = opts
                require(source in hashes, "compiled IP key")
                target = bound[v]["hash"]
                role, opts = "hash", sorted(hashes)
                support = dict(compiler=support, selected_by=bound[v]["va"], substituted=source != target)
            elif role == "callee":
                require(cap in opts, "constructor")
                target = cap
            else:
                target, = opts
            f = F["field"](ref, role, target, support)
            if len(opts) > 1:
                f["basis"] = "outside"
            controls.update((v, j, q) for q in opts if q != target)
            links.append(f)
        require(len(links) == 10 and sum(f["role"] == "hash" for f in links) == 2, "reserve references")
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
