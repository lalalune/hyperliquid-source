"""Test Rust driftsort_main cleanup layouts against complete node #115 FDEs."""
import argparse
import bisect
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-main-placement/rebuild.py"))
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
A, S, R, U, C, V, digest, require = [D[n] for n in ("A", "S", "R", "U", "C", "V", "digest", "require")]
W, P, L, FREE = [Q[n] for n in ("W", "P", "L", "FREE")]
PRIOR = "0ff687ddb06ed57fafe65f28257c6e4c7756a5957f213ef147dc2988bc9eb69f"


def wave_sections(deps):
    sections = {}
    for path in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"4core5slice4sort6stable" not in obj:
            continue
        funcs = [(S["symbol_name"](n), raw, fields)
                 for names, raw, fields in C["object_functions_xindex"](obj) for n in names
                 if n.startswith((D["MAIN"], S["DRIFT"]))]
        named = A["names_by_function"](obj, {n for n, *_ in funcs})
        local = R["local_sections"](obj, {n for n, fs in named.items() if any(not f[3] for f in fs)})
        for n, code, geometry in funcs:
            if n in named:
                fields = [(p, k, a, label or local[n, p]) for p, k, a, label in named[n]]
                require([f[:3] for f in fields] == sorted(geometry) and n not in sections, "Wave 20 object")
                sections[n] = code, fields
    return sections


def inputs(root, deps, profiles, previous):
    source = (A["COLL"] / "census.json").read_bytes()
    require(digest(source) == previous["census_sha256"], "collection census changed")
    all_main = [r for r in json.loads(source)["windows"] if r["source_symbol"].startswith(D["MAIN"])]
    sections = D["templates"](deps, all_main)
    pending = {r["id"] for r in previous["excluded"]}
    rows = {r["start"]: (r, r, "collection", sections) for r in all_main if r["id"] in pending}
    require(len(rows) == len(pending) == 244, "collection exclusions")
    docs, wave = W["inputs"](root)
    tables = {mode: wave_sections(profiles / mode / "deps") for mode in ("release", "o2")}
    for band, w, r, key, raw in wave:
        name = r["source_symbol"]
        if band != "b" or not name.startswith(D["MAIN"]):
            continue
        choices = [mode for mode in ("release", "o2") if mode in r["profiles"] and
                   name in tables[mode] and tables[mode][name][0] == raw]
        require(choices and w["start"] not in rows, "Wave 20 compiler source")
        mode = choices[0]
        require(tuple(f[:3] for f in tables[mode][name][1]) == key[1], "Wave 20 relocation geometry")
        rows[w["start"]] = (w, r, mode, tables[mode])
    excluded = {r["start"] for r in all_main} | set(rows)
    require(len(rows) == 381 and len(excluded) == 601, "caller scope")
    return dict(sorted(rows.items())), excluded, docs


def pairs_from_neighbors(tmp, previous, frames, body, slots, excluded):
    base = {int(v): entry for v, entry in previous["sort_pairs"].items()}
    require(len(base) == 743, "prior reciprocal pairs")
    for v, entry in base.items():
        q, slot = entry["quicksort"], entry["slot"]
        require(v not in excluded and q not in excluded and slots[q] == [slot] and
                digest(body(v)) == entry["sha256"] and digest(body(q)) == entry["quicksort_sha256"],
                "reciprocal pair changed")
    reverse = {s: q for q, ss in slots.items() for s in ss if q in frames and len(ss) == 1}
    extra = {}
    ordered = sorted(base)
    for left, right in zip(ordered, ordered[1:]):
        lower, upper = base[left]["slot"], base[right]["slot"]
        if upper - lower not in (16, 24):
            continue
        candidates, start = {}, (frames[left] + 15) & ~15
        for slot in range(lower + 8, upper, 8):
            if start not in frames or start in excluded or slot not in reverse or reverse[slot] in excluded:
                break
            candidates[start] = slot
            start = (frames[start] + 15) & ~15
        if start != right or len(candidates) != (upper - lower) // 8 - 1:
            continue
        for v, (_, indirect, _) in D["disassemble"](candidates, body, tmp):
            slot = candidates[v]
            if len(indirect[slot]) != 4:
                continue
            q = reverse[slot]
            extra[v] = dict(length=len(body(v)), sha256=digest(body(v)), calls=indirect[slot],
                            left=left, right=right, slot=slot, quicksort=q,
                            quicksort_sha256=digest(body(q)), quicksort_length=len(body(q)))
    require(not extra.keys() & base.keys(), "duplicate sort candidates")
    return dict(sorted({**base, **extra}.items())), extra


def releases(tmp, frames, body, excluded, rows, free):
    starts = sorted(v for v, (_, _, profile, _) in rows.items() if profile == "collection")
    work = []
    for v, end in sorted(frames.items()):
        if not 80 <= end - v <= 384 or v in excluded:
            continue
        i = bisect.bisect_right(starts, v)
        if i == len(starts) or starts[i] - v > 1 << 18:
            continue
        raw = body(v)
        if any(raw[j:j+2] == b"\xff\x25" and v+j+6+struct.unpack_from("<i", raw, j+2)[0] == free
               for j in range(len(raw)-5)):
            work.append((v, raw))

    def evidence(v, seq):
        refs, calls, tails = [], [], []
        for p, b, op in seq:
            pc = v + p
            if b[0] == 0xe8 and len(b) == 5 and op.startswith("call"):
                calls.append((pc, pc + 5 + struct.unpack("<i", b[1:])[0]))
            if len(b) in (6, 7) and "%rip" in op and pc + len(b) + struct.unpack("<i", b[-4:])[0] == free:
                refs.append(pc)
                if b[:2] == b"\xff\x25" and op.startswith("jmp"):
                    tails.append(pc)
        return dict(sha256=digest(body(v)), length=len(body(v)), free=refs, tail=tails, direct=calls)

    drops, nested = {}, {}
    for v, seq in L["decode"](tmp, work):
        result = evidence(v, seq)
        if result["tail"] and len(result["free"]) >= 2:
            drops[v] = result
    targets = {t for r in drops.values() for pc, t in r["direct"][:1]
               if t in frames and t not in excluded and 256 <= frames[t] - t <= 448}
    for v, seq in L["decode"](tmp, [(v, body(v)) for v in sorted(targets)]):
        result = evidence(v, seq)
        if result["free"]:
            nested[v] = result
    return drops, nested


def strict_drift(sections, name, pairs, body, fixed):
    if name not in sections:
        return dict(status="missing")
    code, fields = sections[name]
    names = {f[3] for f in fields} - fixed.keys()
    info = dict(source_sha256=digest(code), length=len(code))
    if len(names) != 1 or not next(iter(names)).startswith(S["QUICK"]):
        return dict(**info, status="additional_references", unresolved=sorted(names))
    quick, = names
    hits = [v for v, item in pairs.items() if item["length"] == len(code) and
            U["place"](code, fields, v, {**fixed, quick: item["slot"]}) == body(v)]
    return dict(**info, status="tested", fields=fields, matches=hits)


def compare(rows, pairs, drops, nested, fixed, body, read, frames):
    records, code, strict = [], bytearray(), {}
    for va, (w, r, profile, sections) in rows.items():
        name = r["source_symbol"]
        raw, fields = sections[name]
        require(digest(raw) == r["source_body_sha256"] and w["end"] == frames[va] == va + len(raw),
                "source and FDE extent")
        for pos, k, a, n in fields:
            direct = n == "_Unwind_Resume" or n not in fixed
            require(k == (4 if direct else 9) and a == -4 and raw[pos:pos+4] == bytes(4), "operand")
        drift_field, = [f for f in fields if f[3].startswith(S["DRIFT"])]
        pos, _, add, drift = drift_field
        others = {f[3] for f in fields} - fixed.keys() - {drift}
        vec = [n for n in others if n.startswith("_ZN4core3ptr") and "drop_in_place" in n]
        child = [n for n in others if n.startswith(Q["DROP"])]
        require(len(vec) == (profile == "collection") and len(child) <= 1 and
                set(vec + child) == others, "drop symbols")
        if drift not in strict.setdefault(profile, {}):
            strict[profile][drift] = strict_drift(sections, drift, pairs, body, fixed)
        pool = [v for v in pairs if abs(v-va) < 1 << 24]
        layouts = []
        if vec:
            for t, drop in drops.items():
                if not 0 < va-t <= 1 << 18:
                    continue
                binding = {vec[0]: t}
                if child:
                    if not drop["direct"] or drop["direct"][0][1] not in nested:
                        continue
                    binding[child[0]] = drop["direct"][0][1]
                layouts.append(binding)
        else:
            layouts.append({})
        require(len(pool) > 1 and layouts, "empty candidate pool")
        # All options are frozen before reading this caller. Every iteration compares the whole body.
        target = read(w)
        matches = []
        for binding in layouts:
            trial = bytearray(U["place"](raw, fields, va, {**fixed, **binding, drift: pool[0]}))
            for helper in pool:
                struct.pack_into("<i", trial, pos, helper + add - va - pos)
                if trial == target:
                    matches.append({**binding, drift: helper})
        require(len(matches) == 1, "non-unique or unsuccessful placement " + w["id"])
        chosen, = matches
        linked = U["place"](raw, fields, va, {**fixed, **chosen})
        before = sum(a == b for a, b in zip(raw, target))
        require(linked == target and digest(linked) == w["target_body_sha256"] and before == r["raw_equal_bytes"],
                "raw comparison " + w["id"])

        def mismatch(delta):
            change = U["place"](raw, fields, va, {**fixed, **chosen, **delta})
            require(change != target, "corruption control")
            return sum(a != b for a, b in zip(change, target))

        different = next(v for v in pool if v != chosen[drift])
        wrong = {n: mismatch({n: chosen[n] + 16}) for n in sorted(others)}
        nearest = {drift: min(pool, key=lambda v: abs(v-va)), **layouts[-1]}
        test = U["place"](raw, fields, va, {**fixed, **nearest})
        records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name,
                            source_sha256=digest(raw), fields=fields, profile=profile, before_raw_equal_bytes=before,
                            sort_options=len(pool), cleanup_layouts=len(layouts), candidate_count=len(pool)*len(layouts),
                            binding=chosen, strict_drift_match=chosen[drift] in strict[profile][drift].get("matches", []),
                            nearest=nearest, nearest_mismatches=[i for i, (a, b) in enumerate(zip(test, target)) if a != b],
                            wrong_binding=different, wrong_binding_mismatches=mismatch({drift: different}),
                            wrong_cleanup_mismatches=wrong, wrong_allocator_mismatches=mismatch({FREE: fixed["memcmp"]}),
                            offset=len(code), length=len(linked), sha256=digest(linked)))
        code.extend(linked)
    return records, code, strict


def generate(root, deps, profiles, cc):
    node = S["NODE"].read_bytes()
    prior = (D["HERE"] / "finite-comparison.json").read_bytes()
    require(digest(node) == S["TARGET"] and digest(prior) == PRIOR, "node #115 or prior evidence")
    previous = json.loads(prior)
    rows, excluded, docs = inputs(root, deps, profiles, previous)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, slots, frames, body, read = V["target"](node, wrapper)
    fixed.update(R["panic_bindings"](slots, read))
    require(previous["fixed_bindings"] == fixed, "allocator or panic bindings changed")
    anchors = U["anchor_table"](*(json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, read, fixed["_Unwind_Resume"])
    fixed[P["PANIC"]], = resolver.slots[resolver.verify_anchor(P["PANIC"])]
    with tempfile.TemporaryDirectory() as tmp:
        pairs, extra = pairs_from_neighbors(Path(tmp), previous, frames, body, slots, excluded)
        drops, nested = releases(Path(tmp), frames, body, excluded, rows, fixed[FREE])
    records, code, strict = compare(rows, pairs, drops, nested, fixed, body, read, frames)
    data = dict(target_sha256=S["TARGET"], mode="finite", prior_sha256=PRIOR, inputs=docs,
                wrapper_sha256=digest(wrapper), allocator_helpers=allocator, anchors=resolver.used,
                fixed_bindings=fixed, additional_sort_candidates=extra, drops=drops, nested=nested, strict_drift=strict,
                linked_sha256=digest(code), bytes=len(code), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                trials=sum(r["candidate_count"] for r in records), records=records)
    return {"finite-code.bin": bytes(code),
            "finite-comparison.json": (json.dumps(data, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="collections ThinLTO deps directory")
    parser.add_argument("--profiles", type=Path, help="Wave 20 B target triple directory containing release and o2")
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp) / "collection")
        profiles = args.profiles
        if not profiles:
            target = Path(tmp) / "wave"
            harness = root / W["CENSUS"].format("b") / "harness"
            env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C save-temps")
            for mode in ("release", "o2"):
                subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", str(harness / "Cargo.toml"),
                                "--profile", mode, "--target", W["TRIPLE"], "--offline", "--locked"],
                               env=env, check=True)
            profiles = target / W["TRIPLE"]
        outputs = generate(root, deps.resolve(), profiles.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
