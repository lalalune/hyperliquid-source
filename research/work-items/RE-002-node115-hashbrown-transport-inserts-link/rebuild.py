"""Replay the TCP timing hash and three IP rate-table callers."""
import argparse
import itertools
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
Y = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-tcp-keys-link/rebuild.py"))
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-thinlto-inserts-link/rebuild.py"))
U, Q, J, S, T, F, digest, fields, read, require = (
    Y[k] for k in ("U", "Q", "J", "S", "T", "F", "digest", "fields", "read", "require")
)
RATE = "RE-012-node115-rate-config"
TIMING = "RE-012-node115-lz4-timing"
RATE_STAMPS = ("59765637e0204d13fe765cd414ea1ef934e7e9869d2047d70aea698fdddc9ee6",
               "0978d3cf66daf6523c1cb945ca99b7fff8a6c400a936aca7b0ad78e203c067c5",
               "17d0c43b23ecadc3c3c38079e2dfeedf4c15368c0828f20cbb4cbccfbe247e4c")
TIMING_STAMPS = ("665b94292a68576201341e992b994a4b066c165606d949724c17244ead8044b7",
                 "9c5c25910b7bea17ae809c5e33b41373c9fda958d5a83acc03f1d051ac359888",
                 "3661c06d35fefbb92f0d3fb9bebcd02b208e35e4833820b4744555b8f5ffa02b")


def selected(p, args, facts, packet, stamps, key, addresses):
    rows, raw = Y["archive"](args, packet, stamps, facts)
    Y["objects"](p, args.build, key.split("-")[0], key)
    groups = {}
    for row in rows:
        if row["start"] in addresses:
            (obj, t), = Y["members"](p, row)
            groups[row["start"]] = U["member"](p, row, raw, obj, t, facts)
    require(set(groups) == addresses, "published probe methods")
    return groups


def reserve_sites(p, facts, key):
    sites = Q["H"]["outside"](p, {key})
    slots = {}
    for fn in sorted({addr for _, addr, _ in sites}):
        calls = [dst for _, dst in p.inspect(fn)[0]]
        if len(calls) != 3 or calls[1:] != [key, key] or p.frames[calls[0]]-calls[0] != 428:
            continue
        slots[p.slot_for(fn)] = dict(address=fn, length=p.frames[fn]-fn, capacity=calls[0])
    require(len(slots) == 3 and len({x["capacity"] for x in slots.values()}) == 1, "shared capacity")
    facts.update(reserve=slots, references=sites)
    return sorted(slots)


def propose(p, groups, predicted, facts, controls):
    _, (vector, value) = I["arrays"](p, facts)
    hashes, reserves = {}, {}
    for v, (obj, _, _, refs) in sorted(groups.items()):
        for ref in refs:
            j, k, a, s = ref
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            data = sec.data()
            if k == 2:
                off = y["st_value"]
                require(a == -5 and sec.name == ".rodata.cst16" and data[off:off+16] == bytes.fromhex(value)
                        and p.ro[vector-p.base:vector-p.base+16] == bytes.fromhex(value), "group vector")
                continue
            hits = J["compatible"](p, data, [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
            if k == 4:
                require("hash_one" in sec.name and len(data) == 404, "IP hash")
                hashes[v], = hits
            else:
                require(k == 9 and "reserve_rehash" in sec.name and not hits, "unmatched inline helper")
                reserves[v] = dict(length=len(data), sha256=digest(data), name=T["report_name"](sec.name))
    key, = set(hashes.values())
    require(set(hashes) == set(reserves) == set(groups), "one hash and growth method per entry")
    slots = reserve_sites(p, facts, key)
    facts.update(compiler_growth=reserves, assignments=[])
    for proposal in itertools.permutations(slots):
        assignment = dict(zip(sorted(groups), proposal, strict=True))
        attempt = {}
        for v, (_, _, code, refs) in sorted(groups.items()):
            plan = {j: {2: vector, 4: key, 9: assignment[v]}[k] for j, k, _, _ in refs}
            candidate = bytearray(code)
            for j, _, a, _ in refs:
                candidate[j:j+4] = (plan[j]-v-j+a).to_bytes(4, "little", signed=True)
            attempt[v] = dict(plan=plan, sha256=digest(candidate))
        facts["assignments"].append(attempt)
    winner, = [case for case in facts["assignments"] if
               all(case[v]["sha256"] == p.rows[v]["target_body_sha256"] for v in groups)]
    for v, (_, _, code, refs) in sorted(groups.items()):
        links = []
        for ref in refs:
            j, k, _, _ = ref
            role, proof = {2: ("vector", value), 4: ("hash", key), 9: ("GOT", slots)}[k]
            f = F["field"](ref, role, winner[v]["plan"][j], proof)
            if k == 9:
                f["basis"] = "whole-body trial"
                controls.update((v, j, q) for q in slots if q != f["destination"])
            links.append(f)
        predicted[v] = links, []


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    timing = selected(p, args, facts, TIMING, TIMING_STAMPS, "lz4_timing-95ef9c9e1699fad1", {0x4767440})
    controls, predicted = set(), {}
    facts.update(anonymous={}, trials={})
    for v, variant in timing.items():
        predicted[v] = Y["trials"](p, v, [variant], facts, controls)
    rate = selected(p, args, facts, RATE, RATE_STAMPS, "rate_config-06932c9ed5c95006",
                    {0x4ef76e0, 0x4ef7fb0, 0x4ef8bb0})
    U["outside"](p)
    propose(p, rate, predicted, facts, controls)
    compiled = {digest(group[2]): group for group in (timing | rate).values()}
    return Y["finish"](p, compiled, predicted, facts, controls)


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
