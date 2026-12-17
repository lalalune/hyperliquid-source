"""Replay the node #115 BTree FromIterator calls with disjoint placement evidence."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-drop-placement/rebuild.py"))
O = runpy.run_path(str(HERE.parent / "RE-002-node115-thinlto-import-link/rebuild.py"))
S, A, C, R, V, U, digest, require = [D[k] for k in ("S", "A", "C", "R", "V", "U", "digest", "require")]
MAP = "_ZN136_$LT$alloc..collections..btree..map..BTreeMap"
SET = "_ZN120_$LT$alloc..collections..btree..set..BTreeSet"
OOM = "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error"
PANIC = "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"
FIXED = (OOM, PANIC, "_rjem_malloc", "_rjem_sdallocx", "_Unwind_Resume")
BASE = "a8e19af8dfe1862d88a377fa87447d3f3dad2fed1b75a3dad6b76346e40b96fb"


def role(name):
    if name in FIXED:
        return name
    for pattern in ("9from_iter", "9bulk_push", "insertion_sort_shift_left", "driftsort_main",
                    "drop_in_place", "4drop17h", "bulk_build_from_sorted_iter"):
        if pattern in name:
            return pattern
    raise ValueError("unclassified reference " + name)


def geometry(raw, fields):
    return raw, tuple((p, k, a, role(n)) for p, k, a, n in fields)


def objects(deps, rows):
    """Recover RELA names from complete functions, including extended section indices."""
    paths = sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o"))
    callers = {}
    for path in paths:
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"btree" not in obj:
            continue
        selected = [(S["symbol_name"](n), raw, fs)
                    for symbols, raw, fs in C["object_functions_xindex"](obj)
                    for n in symbols if n.startswith((MAP, SET)) and "9from_iter17h" in n]
        named = A["names_by_function"](obj, {n for n, *_ in selected})
        local = R["local_sections"](obj, {n for n, fs in named.items() if any(not f[3] for f in fs)})
        for name, raw, fs in selected:
            if name not in named:
                continue
            fields = [(p, k, a, label or local[name, p]) for p, k, a, label in named[name]]
            require(name not in callers and [f[:3] for f in fields] == sorted(fs), "compiler fields")
            callers[name] = raw, fields
    aliases = defaultdict(list)
    for name, (raw, fields) in sorted(callers.items()):
        aliases[geometry(raw, fields)].append(name)
    needed = set()
    for row in rows:
        raw, fields = callers[row["source_symbol"]]
        S["check_template"](row, raw, fields)
        require(digest(raw) == row["source_body_sha256"], "different compiler section")
        for alias in aliases[geometry(raw, fields)]:
            needed.update(n for _, _, _, n in callers[alias][1] if n not in FIXED)
    helpers = defaultdict(set)
    for path in paths:
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF"):
            continue
        for symbols, raw, fs in C["object_functions_xindex"](obj):
            for n in symbols:
                name = S["symbol_name"](n)
                if name in needed:
                    helpers[name].add((raw, tuple(sorted(fs))))
    require(set(helpers) == needed and len(callers) == 840, "incomplete objects")
    return callers, aliases, helpers


def anchors(node, deps, cc):
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, slots, frames, body, read = V["target"](node, wrapper)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    chain = O["error_chain"](std, node, resolver)
    fixed[OOM], = resolver.slots[OOM]
    fixed[PANIC], = slots[resolver.verify_anchor(PANIC)]
    fixed = {n: fixed[n] for n in FIXED}
    require(len(set(fixed.values())) == len(FIXED), "aliased external slots")
    proof = dict(wrapper_sha256=digest(wrapper), allocator=allocator, sysroot=resolver.used, oom=chain)
    return fixed, proof, slots, frames, body, read


def interpolate(frames, outside, measured, slots, fixed):
    """Infer consecutive eight-byte GOT entries only between two unmeasured FDEs."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ordered = sorted(frames)
    entries = {s: v for v, addresses in slots.items() for s in addresses
               if v in frames and v not in measured and s not in fixed.values()}
    witnesses = {}

    def witness(v):
        if v not in witnesses:
            raw = outside(v)
            calls = []
            end = v
            for ins in md.disasm(raw, v):
                end = ins.address + ins.size
                if ins.mnemonic == "call" and ins.size == 6 and ins.bytes[:2] == b"\xff\x15":
                    slot = end + struct.unpack_from("<i", ins.bytes, 2)[0]
                    if slot in entries:
                        calls.append((ins.address, slot))
            require(end == frames[v], "incomplete neighbor disassembly")
            witnesses[v] = dict(end=end, sha256=digest(raw), calls=calls)
        return witnesses[v]["calls"]

    estimates, groups = {}, []
    for v in sorted(measured):
        i = bisect_left(ordered, v)
        if ordered[i-1] in measured:
            continue
        j = i
        while ordered[j] in measured:
            j += 1
        left, right = ordered[i-1], ordered[j]
        lo, hi = witness(left), witness(right)
        run = ordered[i:j]
        item = dict(left=left, right=right, measured=run, proposed=[])
        groups.append(item)
        if len(lo) != 1 or len(hi) != 1 or hi[0][1] - lo[0][1] != 8 * (len(run) + 1):
            continue
        proposal = [lo[0][1] + 8 * k for k in range(1, len(run)+1)]
        if not all(s in entries for s in proposal):
            continue
        item.update(proposed=proposal, functions=[entries[s] for s in proposal])
        estimates.update(zip(run, proposal, strict=True))
    require(sum(len(g["measured"]) for g in groups) == len(measured), "GOT run partition")
    return estimates, dict(witnesses=witnesses, groups=groups)


def plan(node, deps, cc, rows):
    callers, aliases, helpers = objects(deps, rows)
    fixed, proof, slots, frames, body, read = anchors(node, deps, cc)
    measured = {r["start"] for r in rows}

    def outside(v):
        require(v not in measured, "measured FDE used as witness")
        return body(v)

    got, runs = interpolate(frames, outside, measured, slots, fixed)
    sizes = defaultdict(list)
    for va, end in sorted(frames.items()):
        if va not in measured:
            sizes[end-va].append(va)
    candidates, plans = {}, []

    def options(name):
        if name not in candidates:
            variants = []
            for raw, fields in sorted(helpers[name]):
                require(all(k in (2, 4, 9) and raw[p:p+4] == bytes(4) for p, k, _ in fields),
                        "helper field width or operand")
                hits = []
                for address in sizes[len(raw)]:
                    actual = outside(address)
                    if (not fields or fields[0][0] >= 6) and actual[:6] != raw[:6]:
                        continue
                    check = bytearray(actual)
                    for p, _, _ in fields:
                        check[p:p+4] = bytes(4)
                    if check == raw:
                        hits.append([address, digest(actual)])
                variants.append(dict(length=len(raw), source_sha256=digest(raw), fields=fields, hits=hits))
            candidates[name] = variants
        return [v for variant in candidates[name] for v, sha in variant["hits"]]

    for r in rows:
        va, symbol = r["start"], r["source_symbol"]
        raw, fields = callers[symbol]
        require(frames[va] == va + len(raw) == r["end"], "caller extent")
        names = aliases[geometry(raw, fields)]
        predictions = {}
        for idx, (p, k, a, n) in enumerate(fields):
            require(a == -4 and raw[p:p+4] == bytes(4), "caller addend")
            if n in fixed:
                require(k == (4 if n == "_Unwind_Resume" else 9), "external role")
                continue
            refs = sorted({callers[s][1][idx][3] for s in names})
            if k == 9:
                require(role(n) == "driftsort_main", "GOT role")
                proposal = dict(method="adjacent GOT", predicted=got.get(va))
            else:
                require(k == 4, "PLT role")
                eligible = {v for ref in refs for v in options(ref) if abs(v - va) < 1 << 24}
                closest = min(eligible, key=lambda v: (abs(v-va), v), default=None)
                proposal = dict(method="nearest", helpers=refs, eligible=len(eligible), predicted=closest)
            require(predictions.setdefault(n, proposal) == proposal, "inconsistent repeated operand")
        plans.append((r, raw, fields, predictions))
    proof.update(fixed=fixed, interpolation=runs, candidates=candidates)
    return plans, proof, read


def encode(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def rebuild(deps, cc, registry):
    node = S["NODE"].read_bytes()
    listing = (A["COLL"] / "census.json").read_bytes()
    require(digest(node) == S["TARGET"] and digest(registry) == BASE, "target or base registry")
    original = json.loads(listing)
    require(original["target_sha256"] == S["TARGET"], "census target")
    rows = sorted((r for r in original["windows"] if r["family"] == "btree"
                   and "9from_iter17h" in r["source_symbol"]), key=lambda r: r["start"])
    require(len(rows) == 225 and sum(r["bytes"] for r in rows) == 85563, "input cohort")
    ids = {r["id"] for r in rows}
    prior = {r["id"]: r for r in json.loads(registry)["windows"] if r["id"] in ids}
    plans, proof, read = plan(node, deps, cc, rows)
    records, previous = [], []
    code, failures = bytearray(), bytearray()
    totals, roles = Counter(), defaultdict(Counter)
    for r, raw, fields, choices in plans:
        v = r["start"]
        old = prior[r["id"]]
        target = read(r)
        require(old["source"]["body_sha256"] == digest(raw) and
                old["target_body_sha256"] == digest(target) and
                (old["start"], old["end"]) == (v, r["end"]), "prior record")
        previous.append(old)
        fixed = {n: proof["fixed"][n] for _, _, _, n in fields if n in FIXED}
        proposal = {n: item["predicted"] for n, item in choices.items() if item["predicted"] is not None}
        merged = {**fixed, **proposal}
        common = U["place"](raw, [f for f in fields if f[3] in fixed], v, fixed)
        trial = U["place"](raw, [f for f in fields if f[3] in merged], v, merged)
        # One trial per symbol, with identical binding for every repeated use.
        rejected = {n for p, k, a, n in fields
                    if n in merged and trial[p:p+4] != target[p:p+4]}
        require(rejected.isdisjoint(fixed), "incorrect runtime anchor")
        bindings = {n: address for n, address in merged.items() if n not in rejected}
        placed = U["place"](raw, [f for f in fields if f[3] in bindings], v, bindings)
        item = dict(id=r["id"], start=v, end=r["end"], source_symbol=r["source_symbol"],
                    unlinked_sha256=digest(raw), source_offset=len(code), length=len(raw),
                    target_body_sha256=digest(target), fields=fields, choices=choices)
        if rejected:
            item.update(rejected=sorted(rejected), trial_offset=len(failures), trial_sha256=digest(trial),
                        missed_indices=[i for p, k, a, n in fields if n in rejected
                                        for i in range(p, p+4) if trial[i] != target[i]])
            failures.extend(trial)
        remaining, controls = [], []
        for p, k, a, n in fields:
            counter = roles[role(n)]
            counter["fields"] += 1
            if n not in bindings:
                counter["rejected" if n in rejected else "unproposed"] += 1
                require(placed[p:p+4] == bytes(4) != target[p:p+4], "unexpected residual")
                remaining.append(dict(offset=p, width=4, type=k, addend=a))
                continue
            counter["confirmed"] += 1
            require(placed[p:p+4] == target[p:p+4], "incomplete binding")
            shifted = struct.pack("<i", bindings[n] + 8 + a - v - p)
            delta = sum(x != y for x, y in zip(shifted, target[p:p+4], strict=True))
            require(delta > 0, "shifted slot matched")
            controls.append([p, delta])
        residual = {i for f in remaining for i in range(f["offset"], f["offset"] + 4)}
        diff = [i for i, (a, b) in enumerate(zip(placed, target, strict=True)) if a != b]
        require(set(diff) <= residual and bool(diff) == bool(remaining), "unexplained mismatch")
        before = sum(x == y for x, y in zip(raw, target, strict=True))
        common_equal = sum(x == y for x, y in zip(common, target, strict=True))
        require(before == r["raw_equal_bytes"] and before < common_equal <= len(raw) - len(diff),
                "comparison count")
        totals.update(bytes=len(raw), before=before, fixed_equal=common_equal, after=len(raw)-len(diff),
                      differences=len(diff), confirmed=len(controls), unresolved=len(remaining),
                      exact=int(not diff), exact_bytes=0 if diff else len(raw))
        item.update(bindings=bindings, source_body_sha256=digest(placed), relocations=remaining,
                    differences=diff, shifted_mismatches=controls)
        records.append(item)
        code.extend(placed)
    report = dict(target_sha256=S["TARGET"], registry_sha256=BASE, census_sha256=digest(listing),
                  outside=proof, records=records, stats=totals, roles=roles,
                  placed_sha256=digest(code), rejected_sha256=digest(failures))
    print(len(records), dict(totals))
    for key, counts in sorted(roles.items()):
        print(key, dict(counts))
    return {"comparison.json": encode(report), "previous.json": encode(previous),
            "placed.bin": bytes(code), "rejected.bin": bytes(failures)}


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
