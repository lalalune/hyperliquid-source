"""Link the shared Serde visitor calls in each of six node #115 address intervals."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
PRIOR = ITEMS / "RE-002-node115-serde-visitor-stride-link/rebuild.py"
if sha256(PRIOR.read_bytes()).hexdigest() != "2fe41cfffecfddfcbd5822e87e2462b6c861e1889df086970dca938b97ca74ac":
    raise ValueError("prior placement script changed")
S = runpy.run_path(str(PRIOR))
P = S["P"]
digest, require = P["digest"], P["require"]
THUNK = bytes.fromhex("488b07488b4f08488b49184889c7ffe1")
REGISTRY = "625a9dbd7828443976aa5ae88741ea58314b4dd3280e9ccf9f8aab676d27e630"


def outside(methods):
    # Only accept prior visitors whose recorded dependencies resolve all the
    # way back to non-visitor helpers. No cycle can seed this fixed point.
    edges, inputs = {}, {}

    def add(a, sources):
        require(a not in edges and a in methods and all(x in methods for x in sources), "visitor dependency")
        edges[a] = sources

    for name, keys in [("link", ["anchor"]), ("runs", ["left", "right"])]:
        p = ITEMS / ("RE-002-node115-serde-visitor-"+name) / "predictions.tsv"
        inputs[name] = digest(p.read_bytes())
        with p.open() as file:
            for r in csv.DictReader(file, delimiter="\t"):
                if int(r["unequal_bytes"]) == 0:
                    add(int(r["start"], 16), [int(r[k], 16) for k in keys])
    for name, keys in [("peer", []), ("got", ["anchor"]), ("label", ["u8_witness", "bool_witness"]),
                       ("branch", []), ("stride", ["anchor"])]:
        p = ITEMS / ("RE-002-node115-serde-visitor-"+name+"-link") / "linked-comparison.json"
        inputs[name] = digest(p.read_bytes())
        data = json.loads(p.read_bytes())
        require(data["target_sha256"] == P["TARGET"], "proof target")
        for r in data["records"]:
            add(r["start"], [r["bytes_path"][-1][-1]] if name == "branch" else [r[k] for k in keys])
    live = set()
    while True:
        more = {a for a, parents in edges.items() if set(parents) <= live} - live
        if not more:
            break
        live.update(more)
    require(len(live) == 1244 and len(edges) == 25274, "prior disjoint placements")
    return set(methods)-edges.keys(), live, inputs


def placements(clean, text, ro, relro, relocs, ends, sources, methods, ctors, pending, live):
    delta = text["offset"]-text["address"]

    def read(a):
        require(a not in pending, "withheld method")
        return clean[a+delta:ends[a]+delta]

    slot, message = P["fixed_targets"](clean, ro, relocs, read)
    order = sorted(ctors)
    for a, (body, fields) in ctors.items():
        require(P["compare"](body, read(a), fields)["relocation_qualified"], "error constructor")
    require(len(order) == 6 and min(methods) > order[0], "constructor intervals")

    def interval(a):
        return order[bisect_right(order, a)-1]

    @lru_cache(None)
    def valid(table):
        if not relro["address"] <= table <= relro["address"]+relro["size"]-32:
            return False
        off = table+relro["offset"]-relro["address"]
        if struct.unpack_from("<QQQ", clean, off) != (0, 0, 1):
            return False
        return bool(P["PRIOR"]["resolve_expected_vtable"](clean, text, ro, relro, relocs, ends, table))

    tables, seen = {}, defaultdict(set)
    for a in sorted(live):
        raw = read(a)
        bound = [a+o-add+struct.unpack_from("<i", raw, o)[0] for o, _, add in sources[a][1]]
        table, got, display, template, ctor = bound
        require(valid(table) and (slot, message) == (got, template), "outside data")
        require(ctor == interval(a) and read(display) == THUNK, "outside error and display")
        require(P["place"](sources[a], a, bound) == raw, "outside placement")
        seen[ctor].add(display)
        tables[a] = table
    thunks = sorted(a for a, end in ends.items() if end-a == len(THUNK) and a not in pending and read(a) == THUNK)
    display, groups = {}, []
    for ctor in order:
        group = sorted(a for a in methods if interval(a) == ctor)
        if seen[ctor]:
            display[ctor], = seen[ctor]
        else:
            # The two small groups have no independent visitor. Require
            # that every member has the same strictly closest thunk.
            choices = set()
            for a in group:
                near = sorted((abs(a-t), t) for t in thunks)
                require(near[0][0] < near[1][0], "distance tie")
                choices.add(near[0][1])
            display[ctor], = choices
        groups.append(dict(constructor=ctor, display=display[ctor], first=group[0], last=group[-1],
                           outside=len(live.intersection(group)), targets=len(pending.intersection(group))))

    # One vtable proposal at most. Prefer the earlier method at a tie.
    # Determine all operands and materialize all sections before comparison.
    plans = {}
    for group in S["RUNS"]["runs"](methods, ends):
        refs = [i for i, a in enumerate(group) if a in live]
        for i, a in enumerate(group):
            if a not in pending:
                continue
            source, fields = sources[a]
            require(len(source) == ends[a]-a and not any(clean[a+delta:ends[a]+delta]), "withheld extent")
            ctor = interval(a)
            shared = (slot, display[ctor], message, ctor)
            partial = P["place"]((source, fields[1:]), a, shared)
            proposal = None
            if refs:
                _, j = min((abs(i-j), j) for j in refs)
                anchor = group[j]
                table = tables[anchor]+32*(i-j)
                candidate = P["place"](sources[a], a, (table, *shared)) if valid(table) else None
                proposal = (anchor, i-j, table, candidate)
            plans[a] = (partial, shared, proposal)
    require(set(plans) == pending, "proposal coverage")
    return plans, groups, thunks


def serialize(data):
    return (json.dumps(data, separators=(",", ":"), sort_keys=True)+"\n").encode()


def replay(args):
    image, text, ro, relro, relocs, ends = S["BRANCH"]["inputs"]()
    deps = P["build"](args.build_dir) if args.build_dir else args.deps
    sources, methods, ctors = P["load_methods"](deps)
    pending, live, inputs = outside(methods)
    raw = args.registry.read_bytes()
    require(digest(raw) == REGISTRY, "starting registry")
    old = {r["start"]: r for r in json.loads(raw)["windows"]
           if r["id"].startswith("node115-serde-core-vis") and r["target_body_sha256"] != r["source"]["body_sha256"]}
    require(set(old) == pending and len(pending) == 2910, "unfinished cohort")
    delta = text["offset"]-text["address"]
    clean = bytearray(image)
    for a in pending:
        clean[a+delta:ends[a]+delta] = bytes(ends[a]-a)
    plans, groups, thunks = placements(bytes(clean), text, ro, relro, relocs, ends,
                                      sources, methods, ctors, pending, live)

    archive, records, rejected, stats = bytearray(), [], bytearray(), Counter()
    for a, (partial, shared, proposal) in sorted(plans.items()):
        source, fields = sources[a]
        off = fields[0][0]
        original = old[a]
        native = image[a+delta:ends[a]+delta]
        require(digest(native) == original["target_body_sha256"]
                and digest(source) == original["source"]["body_sha256"], "original hashes")
        require(partial[:off] == native[:off] and partial[off+4:] == native[off+4:]
                and partial[off:off+4] == bytes(4), "shared field mismatch")
        trial, table, code = None, None, partial
        if proposal:
            anchor, steps, addr, candidate = proposal
            trial = dict(anchor=anchor, steps=steps, address=addr)
            if candidate is None:
                stats["invalid"] += 1
                trial["status"] = "invalid"
            elif candidate == native:
                table, code = addr, candidate
                trial["status"] = "exact"
            else:
                stats["rejected"] += 1
                trial.update(status="rejected", offset=len(rejected), sha256=digest(candidate),
                             differences=[i for i, (x, y) in enumerate(zip(candidate, native)) if x != y])
                rejected.extend(candidate)
        else:
            stats["no_anchor"] += 1
        remaining = [] if table else [dict(offset=off, width=4, kind=2, addend=-4)]
        require((code == native) == bool(table), "no unrelated raw matches")
        bound = [table, *shared] if table else list(shared)
        selected = fields if table else fields[1:]
        for j, (offset, _, _) in enumerate(selected):
            shifted = bound.copy()
            shifted[j] += 8
            bad = P["place"]((source, selected), a, shifted)
            require(bad[offset:offset+4] != native[offset:offset+4], "single operand shift")
        stats.update(total_bytes=len(source), controls=len(selected),
                     before=sum(x == y for x, y in zip(source, native)),
                     after=sum(x == y for x, y in zip(code, native)))
        if table:
            stats.update(exact=1, exact_bytes=len(source))
        records.append(dict(id=original["id"], start=a, end=ends[a], method=methods[a],
                            unlinked_sha256=digest(source), source_offset=len(archive),
                            source_body_sha256=digest(code), shared=shared, proposal=trial, relocations=remaining))
        archive.extend(code)
    evidence = dict(target_sha256=P["TARGET"], registry_sha256=REGISTRY, inputs=inputs,
                    live=sorted(live), groups=groups, thunks=thunks, summary=dict(stats),
                    placed_sha256=digest(archive), rejected_sha256=digest(rejected), records=records)
    print(dict(stats))
    return {"placed.bin": bytes(archive), "comparison.json": serialize(evidence),
            "previous.json": serialize([old[a] for a in sorted(old)]), "rejected.bin": bytes(rejected)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--build-dir", type=Path)
    group.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in replay(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
