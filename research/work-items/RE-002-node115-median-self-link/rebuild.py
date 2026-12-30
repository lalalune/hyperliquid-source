"""Rebuild Rust median recursion and test the outstanding quicksort caller across earlier compiler groups."""
import argparse
from itertools import product
import json
from pathlib import Path
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-quicksort-triples-link/rebuild.py"))
P = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-bulk-link/rebuild.py"))
A, U, T, C, S, digest, require = [P[n] for n in ("A", "U", "T", "C", "S", "digest", "require")]
R = Q["R"]


def median_data(files, frames, body, read, resolver, fixed):
    rows, closure = {}, {}
    for path, members in files.items():
        if not members:
            continue
        obj = U["Object"](path.read_bytes())
        lookup = {T["canonical"](n): i for n, i in obj.functions.items()}

        def section(symbol):
            index = lookup[symbol]
            raw, fields = obj.section(index), []
            for off, kind, add, ref in sorted(obj.fields[index]):
                key = T["canonical"](ref[0] or obj.sections[ref[1]].removeprefix(".text."))
                require(raw[off:off + 4] == bytes(4) and add == -4, "source field")
                if kind == 9:
                    value, = T["options"](resolver, obj, kind, ref)
                    require(fixed.setdefault(key, value) == value, "native or sysroot slot")
                else:
                    require(kind == 4 and (key in lookup or key == "_Unwind_Resume"), "local direct call")
                fields.append((off, kind, add, key))
            return raw, fields

        for identifier, _, row, original in members:
            symbol = T["canonical"](row["symbol"])
            raw, fields = section(symbol)
            require(symbol.startswith(Q["PIVOT"]) and row["dependency"] == "rust-core" and
                    raw == original and [f[:3] for f in fields] ==
                    [(f["offset"], f["kind"], f["addend"]) for f in row["relocations"]], "pivot geometry")
            own = [pos for pos, kind, _, n in fields if n == symbol and kind == 4]
            require(len(own) == 3, "pivot recursion")
            for name in {f[3] for f in fields} - fixed.keys() - {symbol}:
                require("sort_by" in name and "closure" in name, "unknown comparator")
                first, second = lookup[symbol], lookup[name]
                require(second == first + 2 and obj.sections[first + 1] == ".rela" + obj.sections[first] and
                        obj.sh[second][8] == 16, "comparator section order")
                adjacency = dict(pivot=first, comparator=second, alignment=obj.sh[second][8])
                closure[name] = section(name)
            rows[row["start"]] = identifier, row, raw, fields, symbol
    require((len(rows), len(closure)) == (16, 1), "median cohort")
    comparator, (code, operands) = next(iter(closure.items()))
    matches = [v for v, e in frames.items() if v not in rows and e - v == len(code) and
               U["place"](code, operands, v, fixed) == body(v)]
    require(matches, "missing comparator")
    info = dict(symbol=comparator, source_sha256=digest(code), fields=operands, section_order=adjacency,
                matches={v: digest(body(v)) for v in matches})
    archive, records, direct, finite = bytearray(), [], {}, []
    for va, (identifier, row, raw, fields, symbol) in sorted(rows.items()):
        choices = [None]
        if any(f[3] == comparator for f in fields):
            address = (va + len(raw) + 15) & ~15
            require(address in matches, "adjacent comparator")
            choices = [address]
        value, = choices
        linked = U["place"](raw, fields, va, {**fixed, symbol: va, comparator: value})
        target = read(row)
        require(linked == target, "median comparison " + identifier)
        wrong = U["place"](raw, fields, va, {**fixed, symbol: va + 1, comparator: value})
        require(wrong != target, "recursive control")
        record = dict(id=identifier, source_symbol=symbol, dependency=row["dependency"], fields=fields,
                      binding=va, comparator=value, source_sha256=digest(raw), sha256=digest(linked),
                      length=len(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                      wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)))
        if value is not None:
            other = next(v for v in matches if v != value)
            invalid = U["place"](raw, fields, va, {**fixed, symbol: va, comparator: other})
            require(invalid != target, "wrong comparator")
            info.update(wrong_binding=other, mismatches=[i for i, (x, y) in enumerate(zip(invalid, target)) if x != y])
        direct[va] = symbol
        record["offset"] = len(archive)
        archive.extend(linked)
        records.append(record)
    return archive, records, direct, finite, info


def family_candidates(va, frames, body, direct):
    listings = {}
    choices = {Q["PIVOT"]: dict(direct), Q["GENERAL"]: {}}
    for label in ("core-sort", "sort-reverse", "sort-census"):
        packet = HERE.parent / ("RE-002-node115-" + label + "-link")
        for mode in ("linked", "finite"):
            path = packet / (mode + "-comparison.json")
            if not path.exists():
                continue
            listing = path.read_bytes()
            report = json.loads(listing)
            archive = (packet / (mode + "-code.bin")).read_bytes()
            require(report["target_sha256"] == S["TARGET"], "sort input identity")
            listings[str(path.relative_to(HERE.parent))] = digest(listing)
            for row in report["records"]:
                symbol = row["source_symbol"]
                if not symbol.startswith(tuple(choices)):
                    continue
                start = int(row["id"].rsplit("-", 1)[1], 16)
                if abs(start - va) >= 2**21:
                    continue
                raw = archive[row["offset"]:row["offset"] + row["length"]]
                require(start != va and len(raw) == frames[start] - start and
                        digest(raw) == row["sha256"] and raw == body(start), "disjoint helper")
                key, = [prefix for prefix in choices if symbol.startswith(prefix)]
                choices[key][start] = symbol
    return {prefix: {v: n for v, n in sorted(values.items()) if abs(v - va) < 2**21}
            for prefix, values in choices.items()}, listings


def generate(root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocators = A["index_node"](node, wrapper)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    fixed.update(R["panic_bindings"](resolver.slots, read))
    selected = set((HERE / "input-ids.txt").read_text(encoding="utf-8").splitlines())
    files, _, sources = P["inputs"](root, deps, overlay, selected)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}

    def body(va):
        return node[va + delta:frames[va] + delta]

    archive, records, direct, finite, info = median_data(files, frames, body, read, resolver, fixed)
    linked = dict(target_sha256=S["TARGET"], inputs=sources, fixed_bindings=fixed, comparator=info,
                  allocator_helpers=allocators, wrapper_sha256=digest(wrapper), anchors=resolver.used,
                  linked_sha256=digest(archive), bytes=len(archive), records=records,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
    rows, templates, payloads, inputs = Q["inputs"](deps, resolver)
    earlier = (Q["HERE"] / "finite-comparison.json").read_bytes()
    deferred, = json.loads(earlier)["deferred"]
    va, = [v for v, r in rows.items() if r["id"] == deferred["id"]]
    require(not any(deferred["choices"].values()), "earlier missing helper pair")
    row = rows[va]
    symbol = row["source_symbol"]
    raw, fields = templates[symbol]
    drift, anchors = Q["references"]({va: row}, payloads, resolver.slots, frames, body, fixed)
    bindings = {**fixed, symbol: drift[va]["slot"]}
    for witness in anchors.values():
        for _, name, addr in witness["loads"]:
            require(bindings.setdefault(name, addr) == addr, "panic data")
    d, = [n for _, _, _, n in fields if n.startswith(Q["DRIFT"])]
    bindings[d] = drift[va]["va"]
    choices, listings = family_candidates(va, frames, body, direct)
    names = [next(f[3] for f in fields if f[3].startswith(prefix)) for prefix in choices]
    require(set(names) == deferred["choices"].keys(), "helper family")
    trials = {pair: U["place"](raw, fields, va, {**bindings, **dict(zip(names, pair))})
              for pair in product(*choices.values())}
    target = read(row)
    pair, = [k for k, b in trials.items() if b == target]
    require(len(set(trials.values())) == len(trials) > 1, "distinct cross-build links")
    alternate = next(k for k in trials if k != pair)
    control = trials[alternate]
    require(control != target, "cross-build control")
    solved = {**bindings, **dict(zip(names, pair))}
    finite.append((dict(id=row["id"], source_symbol=symbol, dependency=row["dependency"],
                        fields=fields, bindings={n: v for n, v in solved.items() if n not in fixed},
                        source_sha256=digest(raw), sha256=digest(trials[pair]), length=len(raw),
                        selected_pair=pair, wrong_pair=alternate,
                        before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                        wrong_binding_mismatches=sum(a != b for a, b in zip(control, target))), trials[pair]))
    other = bytearray()
    for record, code in finite:
        record["offset"] = len(other)
        other.extend(code)
    result = dict(target_sha256=S["TARGET"], inputs=inputs, previous_sha256=digest(earlier),
                  candidates=choices, prior_reports=listings, reverse_drift=drift, witnesses=anchors,
                  payloads=payloads, trials=[(k, digest(v)) for k, v in trials.items()],
                  linked_sha256=digest(other), bytes=len(other), records=[r for r, _ in finite],
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r, _ in finite))
    return {"linked-code.bin": bytes(archive), "finite-code.bin": bytes(other),
            "linked-comparison.json": (json.dumps(linked, indent=2) + "\n").encode(),
            "finite-comparison.json": (json.dumps(result, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--collection-deps", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.collection_deps or C["rebuild_harness"](Path(tmp))
        outputs = generate(args.objects.resolve(), deps.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
