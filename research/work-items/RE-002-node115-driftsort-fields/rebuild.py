"""Rebuild allocator, exception and sort fields of Rust driftsort_main in node #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
Z = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-cleanup-link/rebuild.py"))
D, S, A, U, R, V, C, P, require, digest = (Z[k] for k in
    ("D", "S", "A", "U", "R", "V", "C", "P", "require", "digest"))
BASE = "16430f0539466a1793bccf1ff1ddcddde252626ded36caa0f8898c7b782512d0"


def encode(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def geometry(fields):
    def role(symbol):
        if symbol.startswith(S["DRIFT"]):
            return "drift"
        if symbol.startswith("_ZN4core3ptr") and "drop_in_place" in symbol:
            return "drop"
        if symbol.startswith(Z["Q"]["DROP"]):
            return "child"
        return symbol
    return tuple((p, k, a, role(n)) for p, k, a, n in fields)


def plan(deps, cc, node):
    census = (A["COLL"] / "census.json").read_bytes()
    rows = [r for r in json.loads(census)["windows"] if r["source_symbol"].startswith(D["MAIN"])]
    require(len(rows) == 464, "original cohort")
    sections = D["templates"](deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, slots, frames, body, read = V["target"](node, wrapper)
    fixed.update(R["panic_bindings"](slots, read))
    anchors = U["anchor_table"](*(json.loads((U[n] / "census.json").read_bytes())
                                 for n in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, read, fixed["_Unwind_Resume"])
    fixed[P["PANIC"]], = resolver.slots[resolver.verify_anchor(P["PANIC"])]
    excluded = {r["start"] for r in rows}

    def outside(address):
        require(address not in excluded, "wrapper leaked into helper search")
        return body(address)

    pairs = D["verified"](node, slots, frames, outside, fixed, excluded)
    aliases = defaultdict(list)
    for name, (raw, fields) in sorted(sections.items()):
        if name.startswith(D["MAIN"]):
            drift, = [n for _, _, _, n in fields if n.startswith(S["DRIFT"])]
            aliases[raw, geometry(fields)].append((name, drift))
    plans, candidates = [], {}
    for r in sorted(rows, key=lambda row: row["start"]):
        va = r["start"]
        if va in (0x16713c0, 0x16714e0):
            continue  # Reserved for independent comparison with the clap functions.
        raw, fields = sections[r["source_symbol"]]
        require(va + len(raw) == frames[va] == r["end"], "wrapper FDE")
        require(all(k in (4, 9) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a, n in fields),
                "wrapper operands")
        drift, = [n for _, _, _, n in fields if n.startswith(S["DRIFT"])]
        options = defaultdict(list)
        for alias, symbol in aliases[raw, geometry(fields)]:
            if symbol not in candidates:
                candidates[symbol] = Z["strict_drift"](sections, symbol, pairs, outside, fixed)
            for address in candidates[symbol].get("matches", []):
                if abs(va - address) < 1 << 24:
                    options[address].append((alias, symbol))
        nearest = min(options, key=lambda t: (abs(t - va), t), default=None)
        plans.append((r, raw, fields, drift, nearest, dict(options)))
    require(len(plans) == 462, "measured subset")
    proof = dict(census_sha256=digest(census), fixed=fixed, allocation=allocator, anchors=resolver.used,
                 wrapper_sha256=digest(wrapper), pairs=pairs, callees=candidates)
    return plans, proof, read


def rebuild(deps, cc, registry):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"] and digest(registry) == BASE, "wrong node or registry")
    prior = {r["id"]: r for r in json.loads(registry)["windows"]}
    plans, proof, read = plan(deps, cc, node)
    records, previous = [], []
    counts = Counter()
    code, rejected = bytearray(), bytearray()
    for r, raw, fields, drift, nearest, options in plans:
        va = r["start"]
        bound = {n: proof["fixed"][n] for _, _, _, n in fields if n in proof["fixed"]}
        common = [f for f in fields if f[3] in bound]
        proposed = common.copy()
        base = U["place"](raw, common, va, bound)
        if nearest is not None:
            bound[drift] = nearest
            proposed.extend(f for f in fields if f[3] == drift)
        trial = U["place"](raw, proposed, va, bound)
        target = read(r)
        w = prior[r["id"]]
        require(w["source"]["body_sha256"] == digest(raw) and w["target_body_sha256"] == digest(target)
                and (w["start"], w["end"]) == (va, r["end"]), "previous record")
        previous.append(w)
        item = dict(id=r["id"], start=va, end=r["end"], source_symbol=r["source_symbol"],
                    unlinked_sha256=digest(raw), source_offset=len(code), length=len(raw),
                    target_body_sha256=digest(target), fields=fields, choices=options, predicted=nearest)
        dp, = [p for p, _, _, n in fields if n == drift]
        if nearest is not None:
            if trial[dp:dp+4] != target[dp:dp+4]:
                counts["rejected"] += 1
                item.update(rejected_offset=len(rejected), rejected_sha256=digest(trial),
                            rejected_indices=[i for i in range(dp, dp+4) if trial[i] != target[i]])
                rejected.extend(trial)
                del bound[drift]
            else:
                counts["confirmed"] += 1
        else:
            counts["no_prediction"] += 1
        placed = trial if drift in bound else base
        remaining, negative = [], []
        for p, k, a, n in fields:
            if n not in bound:
                require(k == 4 and placed[p:p+4] == bytes(4) != target[p:p+4], "unresolved PLT32")
                remaining.append(dict(offset=p, width=4, type=k, addend=a))
            else:
                require(placed[p:p+4] == target[p:p+4], "wrong shared placement")
                wrong = struct.pack("<i", bound[n] + 8 + a - va - p)
                delta = sum(a != b for a, b in zip(wrong, target[p:p+4]))
                require(delta > 0, "corrupt binding")
                negative.append([p, delta])
        residual = {i for f in remaining for i in range(f["offset"], f["offset"]+4)}
        diff = [i for i, (a, b) in enumerate(zip(placed, target)) if a != b]
        require(set(diff) <= residual and bool(diff) == bool(remaining), "residual")
        before = sum(a == b for a, b in zip(raw, target))
        require(before == r["raw_equal_bytes"] and before < len(raw) - len(diff), "source comparison")
        counts.update(bytes=len(raw), before=before, common=sum(a == b for a, b in zip(base, target)),
                      after=len(raw)-len(diff), differences=len(diff), fields=len(negative),
                      remaining=len(remaining), exact=int(not diff), exact_bytes=0 if diff else len(raw))
        item.update(bindings=bound, source_body_sha256=digest(placed), relocations=remaining,
                    differences=diff, shifted_mismatches=negative)
        code.extend(placed)
        records.append(item)
    report = dict(target_sha256=S["TARGET"], registry_sha256=BASE, outside=proof, records=records,
                  stats=counts, placed_sha256=digest(code), rejected_sha256=digest(rejected))
    print(len(records), dict(counts))
    return {"comparison.json": encode(report), "previous.json": encode(previous),
            "placed.bin": bytes(code), "rejected.bin": bytes(rejected)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        outputs = rebuild(deps.resolve(), args.cc, args.registry.read_bytes())
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
