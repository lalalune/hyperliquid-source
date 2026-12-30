"""Predict duplicated panic Locations in node #115 with all measured callers withheld."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-thinlto-import-link/rebuild.py"))
M = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-mono-link/rebuild.py"))
D = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-main-placement/rebuild.py"))
A, U, C, S, digest, require = [T[n] for n in ("A", "U", "C", "S", "digest", "require")]
UNWRAP = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"


def fit(points, count, weighted=True):
    """All globally optimal ranks for every unassigned site, forward and backward."""
    def solve(sites):
        require(sites[0][1] in (None, 0), "first rank")
        costs = [{0: 0}]
        for (prev, _), (va, anchor) in zip(sites, sites[1:]):
            curr = {}
            for last, value in costs[-1].items():
                for rank, penalty in ((last, abs(va - prev) if weighted else 0), (last + 1, 0)):
                    if rank >= count or anchor is not None and anchor != rank:
                        continue
                    curr[rank] = min(curr.get(rank, 1 << 60), value + penalty)
            require(curr, "inconsistent anchors or impossible rank order")
            costs.append(curr)
        return costs

    left = solve(points)
    right = solve([(v, count - 1 - n if n is not None else None) for v, n in reversed(points)])[::-1]
    require(count - 1 in left[-1], "last rank")
    optimum = left[-1][count - 1]
    choices = {}
    for (v, known), before, after in zip(points, left, right, strict=True):
        if known is None:
            choices[v] = sorted(n for n, cost in before.items()
                                if cost + after.get(count - 1 - n, 1 << 60) == optimum)
            require(choices[v], "no feasible rank")
    return optimum, choices


def check_solver():
    # Equal spans must preserve ties. An interior address near an endpoint should select that rank.
    require(fit([(1, 0), (3, None), (5, 1)], 2) == (2, {3: [0, 1]}), "tie handling")
    require(fit([(1, 0), (2, None), (10, 1)], 2) == (1, {2: [0]}), "distance")
    require(fit([(1, 0), (2, None), (10, 2)], 3) == (0, {2: [1]}), "surjective assignment")
    try:
        fit([(1, 0), (2, 1), (3, 0), (4, 1)], 2)
    except ValueError:
        return
    raise ValueError("reversed witness ranks accepted")


def ids(label):
    return set((HERE / (label + "-ids.txt")).read_text(encoding="utf-8").splitlines())


def compiler_input(root, mono, evidence, resolver, overlay):
    """Only input ID lists are reused from the finite results. Reopen original compiler sections."""
    original, earlier, _ = T["select"]()
    wanted = ids("earlier")
    paths = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
             *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        paths = sorted(overlay.glob("**/release/deps")) + paths
    selected = []
    for cgu, group in sorted(original.items()):
        rows = [r for r in group if r[0] in wanted]
        if not rows:
            continue
        path = next(d / cgu for d in paths if (d / cgu).is_file())
        o = U["Object"](path.read_bytes())
        indexes = {T["T"]["canonical"](n): i for n, i in o.functions.items()}
        for identifier, r, raw in rows:
            name = T["T"]["canonical"](r["symbol"])
            i = indexes[name]
            require(o.section(i) == raw, "original ThinLTO section")
            refs = sorted(o.fields[i])
            require([t[:3] for t in refs] == [(f["offset"], f["kind"], f["addend"])
                                              for f in r["relocations"]], "original geometry")
            fields, choices, symbols = T["targets"](o, refs, resolver, {})
            labels = [s["symbol"] for s in symbols]
            selected.append((identifier, r, name, cgu, raw, fields, choices, labels))
    require({row[0] for row in selected} == wanted and len(selected) == 54, "older IDs")
    mono_ids = ids("wave20")
    all_rows, meta = M["select"](evidence)
    for build in ("cg1", "cg2"):
        rows = [t for t in all_rows if t[0]["id"] in mono_ids and t[1]["build"] == build]
        directory = mono / build / M["W"]["TRIPLE"] / "release/deps"
        templates = M["templates"](directory, {row[3] for row in rows})
        for x, r, raw, key in rows:
            options = [(n, o, i) for n, o, i in templates[key] if M["family"](n) == M["family"](r["symbol"])]
            resolved = {}
            for n, o, i in options:
                require(o.section(i) == raw, "original mono section")
                refs = sorted(o.fields[i])
                fs, choices, symbols = T["targets"](o, refs, resolver, {})
                resolved[n] = (fs, choices, [s["symbol"] for s in symbols])
            require(len({json.dumps(t[:2]) for t in resolved.values()}) == 1, "mono alias disagreement")
            name = r["symbol"] if r["symbol"] in resolved else min(resolved)
            selected.append((x["id"], {**r, "target_body_sha256": x["target_body_sha256"]},
                             name, build, raw, *resolved[name]))
    require({row[0] for row in selected} == wanted | mono_ids and len(selected) == 66, "full ID set")
    return sorted(selected), dict(earlier=earlier, mono_sha256=meta["mono_sha256"])


def find_witnesses(frames, body, withheld, slot, addresses):
    """Inspect only FDEs outside all test extents. Decode each hit to confirm instruction boundaries."""
    screened = {}
    for va, end in frames.items():
        if va in withheld or end - va < 13:
            continue
        raw = body(va)
        start = 0
        while True:
            off = raw.find(b"\x48\x8d\x3d", start)
            if off < 0 or off + 13 > len(raw):
                break
            start = off + 1
            if raw[off + 7:off + 9] != b"\xff\x15":
                continue
            if va + off + 13 + struct.unpack_from("<i", raw, off + 9)[0] != slot:
                continue
            reference = va + off + 7 + struct.unpack_from("<i", raw, off + 3)[0]
            if reference in addresses:
                screened.setdefault(va, []).append((va + off, reference))
    witnesses = {}
    with tempfile.TemporaryDirectory() as tmp:
        for va, (_, indirect, loads) in D["disassemble"](screened, body, Path(tmp)):
            calls, locations = set(indirect[slot]), set(loads)
            require(va not in withheld and all(pair in locations and pair[0] + 7 in calls
                                                for pair in screened[va]), "instruction boundary")
            witnesses[va] = dict(length=len(body(va)), sha256=digest(body(va)), loads=screened[va])
    return witnesses


def infer(rows, witnesses):
    pending = defaultdict(set)
    for _, r, _, _, _, fields, options, labels in rows:
        require(UNWRAP in labels and all(options), "unbound compiler reference")
        for pos, k, add, key in fields:
            require(k in (2, 4, 9) and add == -4 and (len(options[key]) > 1) == (k == 2), "field scope")
            if k == 2:
                pending[tuple(options[key])].add(r["start"])
    result, index = [], {}
    for choices, withheld in sorted(pending.items()):
        require(tuple(sorted(set(choices))) == choices, "rank order")
        points = {va: None for va in withheld}
        known = {}
        for va, trace in witnesses.items():
            ranks = {choices.index(p) for _, p in trace["loads"] if p in choices}
            if ranks:
                known[va], = ranks
        points.update(known)
        ordered = sorted(points.items())
        _, feasible = fit(ordered, len(choices), False)
        score, optimum = fit(ordered, len(choices))
        unique = {}
        for va, support in optimum.items():
            rank, = support
            unique[va] = rank
            neighbors = {n for w, n in known.items() if abs(va - w) < 65536}
            index[va, choices] = (len(result), choices[rank],
                                  choices[next(iter(neighbors))] if len(neighbors) == 1 else None)
        result.append(dict(addresses=choices, anchors=known, feasible=feasible, optimal=unique, span=score))
    return result, index


def generate(root, mono, evidence, cc, overlay):
    check_solver()
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    wrapper = A["rallocx_wrapper"](root / "pr-merger-1-w7a/release/deps", cc)
    read, fixed, allocator = A["index_node"](node, wrapper)
    tables = (json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN"))
    resolver = U["Resolver"](node, U["anchor_table"](*tables), read, fixed["_Unwind_Resume"])
    for name, address in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(address)
    slot, = resolver.slots[resolver.verify_anchor(UNWRAP)]
    rows, inputs = compiler_input(root, mono, evidence, resolver, overlay)
    measured = {r["start"]: r["end"] for _, r, *_ in rows}
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(len(measured) == 66 and all(frames[v] == e for v, e in measured.items()), "withheld FDEs")
    extents = sorted(frames.items())
    require(all(end <= start for (_, end), (start, _) in zip(extents, extents[1:])), "overlapping FDEs")
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]

    def body(va):
        require(va not in measured, "measured data used for prediction")
        return node[va + shift:frames[va] + shift]

    addresses = {v for *_, choices, _ in rows for options in choices if len(options) > 1 for v in options}
    witnesses = find_witnesses(frames, body, measured, slot, addresses)
    plans, ranks = infer(rows, witnesses)
    require((len(plans), len(addresses), len(witnesses), len(ranks)) == (7, 104, 1270, 108),
            "incomplete disjoint reference sets")
    archive, records, bad_local = bytearray(), [], []
    for identifier, r, symbol, build, raw, fields, options, labels in rows:
        va = r["start"]
        resolved, local, refs = [], [], []
        for name, choices in zip(labels, options, strict=True):
            plan, value, near = ranks[va, tuple(choices)] if len(choices) > 1 else (None, choices[0], choices[0])
            resolved.append(value)
            local.append(near)
            refs.append(dict(symbol=name, plan=plan, value=value))
        linked = U["place"](raw, fields, va, resolved)
        predicted = None if None in local else U["place"](raw, fields, va, local)
        field = next(key for _, kind, _, key in fields if kind == 2)
        invalid = next(v for v in options[field] if v != resolved[field])
        wrong = U["place"](raw, fields, va, [invalid if j == field else v for j, v in enumerate(resolved)])
        target = read(r)
        if predicted is not None and predicted != target:
            bad_local.append(dict(id=identifier, predicted_sha256=digest(predicted),
                                  mismatch_offsets=[i for i, (a, b) in enumerate(zip(predicted, target)) if a != b]))
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and wrong != target and before < len(raw) and
                before == r.get("raw_equal_bytes", before) and not r.get("raw_equal"), "raw comparison")
        records.append(dict(id=identifier, dependency=r["dependency"], source_symbol=symbol,
                            source_sha256=digest(raw), build=build, fields=fields, references=refs,
                            local_prediction=local, offset=len(archive), length=len(linked), sha256=digest(linked),
                            before_raw_equal_bytes=before, wrong_binding=invalid,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(linked)
    report = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  inputs=inputs, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                  anchors=resolver.used, unwrap_slot=slot, plans=plans, witnesses=witnesses,
                  failed_local_predictions=bad_local, records=records)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, required=True)
    parser.add_argument("--mono-objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.objects.resolve()
    mono = args.mono_objects or root / "w20-sysroot-mono/verify"
    files = generate(root, mono, args.evidence_root.resolve(), args.cc, args.overlay)
    for name, blob in files.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
