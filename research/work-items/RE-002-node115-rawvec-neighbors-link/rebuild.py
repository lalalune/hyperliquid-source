"""Link older RawVec callers via verified whole helpers and separate neighboring call sites."""
import argparse
import bisect
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-thinlto-import-link/rebuild.py"))
D = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-main-placement/rebuild.py"))
A, U, C, S, digest, require = (T[k] for k in ("A", "U", "C", "S", "digest", "require"))
V, place = D["V"], U["place"]
FINISH = V["FINISH"]
RESERVE = A["RESERVE"].split("17h")[0] + "17h"


def symbol(name):
    return T["T"]["canonical"](name.removeprefix(".text.").removeprefix("unlikely."))


def section(obj, index):
    raw = obj.section(index)
    refs = []
    for pos, kind, add, ref in sorted(obj.fields[index]):
        name = symbol(ref[0] or obj.sections[ref[1]])
        require(add == -4 and raw[pos:pos + 4] == bytes(4) and
                kind == (4 if name.startswith((FINISH, RESERVE)) or name == "_Unwind_Resume" else 9),
                "source operand")
        refs.append((pos, kind, add, name))
    return raw, refs


def inputs(root, overlay, fixed):
    groups, sources, _ = T["select"]()
    selected = set((HERE / "input-ids.txt").read_text(encoding="utf-8").splitlines())
    directories = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
                   *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    rows, helpers = [], {}
    for cgu, membership in sorted(groups.items()):
        candidates = [row for row in membership if row[0] in selected]
        if not candidates:
            continue
        path = next(q / cgu for q in directories if (q / cgu).is_file())
        o = U["Object"](path.read_bytes())
        mapping = {symbol(n): i for n, i in o.functions.items()}

        def helper(n):
            if n not in mapping:
                return False
            raw, fields = section(o, mapping[n])
            require(helpers.setdefault(n, (raw, fields)) == (raw, fields), "conflicting compiler definitions")
            if n.startswith(RESERVE):
                inner, = [ref for _, _, _, ref in fields if ref.startswith(FINISH)]
                require(helper(inner), "missing finish_grow")
            return True

        for identifier, r, raw in candidates:
            name = symbol(r["symbol"])
            code, fields = section(o, mapping[name])
            require(raw == code and [f[:3] for f in fields] ==
                    [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]],
                    "older Rust source")
            method, = {n for _, _, _, n in fields if n not in fixed}
            require(method.startswith((FINISH, RESERVE)), "unexpected reference")
            present = helper(method)
            require(present or method.startswith(RESERVE), "missing local finish_grow")
            rows.append((identifier, r, name, raw, fields, method, present))
    require(len(rows) == len(selected) == 55, "input cohort")
    return sorted(rows), helpers, sources


def nearest(start, possible):
    ordered = sorted((abs(start - v), v) for v in possible)
    if not ordered or len(ordered) > 1 and ordered[0][0] == ordered[1][0]:
        return None
    return ordered[0][1]


def locations(helpers, frames, fixed, body, measured):
    by_size = defaultdict(list)
    for va, end in frames.items():
        if va not in measured:
            by_size[end - va].append(va)
    evidence, starts = {}, {}
    for prefix in (FINISH, RESERVE):
        for name, (raw, fields) in sorted(helpers.items()):
            if not name.startswith(prefix):
                continue
            refs = {f[3] for f in fields}
            if prefix == FINISH:
                require(refs <= {"_rjem_malloc", "_rjem_mallocx", "_rjem_realloc", "_rjem_rallocx"},
                        "allocator imports")
            else:
                inner, = refs - {V["ERROR"]}
                require(inner in starts and inner.startswith(FINISH), "reserve dependency")
            hits = []
            for va in by_size[len(raw)]:
                bindings = fixed
                if prefix == RESERVE:
                    addr = nearest(va, starts[inner])
                    if addr is None:
                        continue
                    bindings = {**fixed, inner: addr}
                code = place(raw, fields, va, bindings)
                if code == body(va):
                    hits.append(dict(start=va, sha256=digest(code),
                                     finish_grow=addr if prefix == RESERVE else None))
            require(hits, "missing complete helper")
            evidence[name] = dict(source_sha256=digest(raw), length=len(raw), fields=fields, hits=hits)
            starts[name] = [p["start"] for p in hits]
    return starts, evidence


def reserve_witnesses(rows, frames, starts, body):
    measured = {r[1]["start"] for r in rows}
    needed = sorted(r[1]["start"] for r in rows if not r[-1])
    reserve = {v for n, vs in starts.items() if n.startswith(RESERVE) for v in vs}
    screened = set()
    for va, end in frames.items():
        if va in measured or va in reserve or end - va < 5:
            continue
        pos = bisect.bisect_left(needed, va - 65535)
        if pos == len(needed) or needed[pos] >= va + 65536:
            continue
        raw, off = body(va), -1
        while True:
            off = raw.find(b"\xe8", off + 1)
            if off < 0 or off + 5 > len(raw):
                break
            if va + off + 5 + struct.unpack_from("<i", raw, off + 1)[0] in reserve:
                screened.add(va)
                break
    # Only the nearest flanking references are needed. Decode complete external FDEs.
    selected = set()
    neighbors = {}
    sites = sorted(screened)
    for va in needed:
        pos = bisect.bisect_left(sites, va)
        close = [v for v in sites[max(pos - 1, 0):pos + 1] if abs(v - va) < 65536]
        require(close, "no reserve witnesses")
        neighbors[va] = close
        selected.update(close)
    traces = {}
    with tempfile.TemporaryDirectory() as tmp:
        for va, (direct, _, _) in D["disassemble"](selected, body, Path(tmp)):
            target, = direct.keys() & reserve
            traces[va] = dict(start=va, length=len(body(va)), sha256=digest(body(va)),
                              calls=direct[target], destination=target)
    predicted = {}
    for va, close in neighbors.items():
        ranked = sorted((abs(v - va), traces[v]["destination"]) for v in close)
        if len(ranked) == 2 and ranked[0][1] != ranked[1][1]:
            require(4 * ranked[0][0] < ranked[1][0], "disagreeing equidistant witnesses")
            method = "nearer flank"
        else:
            method = "matching flanks" if len(ranked) == 2 else "single flank"
        predicted[va] = ranked[0][1], close, method
    require(not measured & traces.keys(), "measured witness")
    return traces, predicted


def generate(root, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    wrapper = A["rallocx_wrapper"](root / "pr-merger-1-w7a/release/deps", cc)
    fixed, allocators, _, frames, body, read = V["target"](node, wrapper)
    rows, helpers, sources = inputs(root, overlay, fixed)
    measured = {r[1]["start"] for r in rows}
    starts, evidence = locations(helpers, frames, fixed, body, measured)
    traces, predictions = reserve_witnesses(rows, frames, starts, body)
    reserve = sorted(v for n, vs in starts.items() if n.startswith(RESERVE) for v in vs)
    direct = sorted(v for n, vs in starts.items()
                    if n.startswith(RESERVE) and len(helpers[n][0]) == 142 for v in vs)
    archive, records, misses = bytearray(), [], []
    for identifier, r, name, raw, fields, callee, present in rows:
        va = r["start"]
        if present:
            value = nearest(va, starts[callee])
            nearby, method = [], "nearest whole same-symbol helper"
        else:
            value, nearby, method = predictions[va]
        require(value is not None, "ambiguous helper")

        def link(target):
            return place(raw, fields, va, {**fixed, callee: target})

        linked = link(value)
        baseline = nearest(va, direct) if callee.startswith(RESERVE) else value
        alternatives = reserve if callee.startswith(RESERVE) else sorted(set(
            v for n, vs in starts.items() if n.startswith(FINISH) for v in vs))
        invalid = next(a for a in alternatives if a != value)
        wrong = link(invalid)
        target = read(r)
        if baseline != value:
            old = link(baseline)
            misses.append(dict(id=identifier, prediction=baseline, predicted_sha256=digest(old),
                               mismatch_offsets=[j for j, (a, b) in enumerate(zip(old, target)) if a != b]))
        before = sum(a == b for a, b in zip(raw, target))
        require(before < len(raw) and linked == target and wrong != target, "raw comparison " + identifier)
        archive_at = len(archive)
        archive.extend(linked)
        records.append(dict(id=identifier, dependency=r["dependency"], source_symbol=name,
                            source_sha256=digest(raw), cgu=r["cgu"], fields=fields, callee=callee,
                            method=method, witnesses=nearby, binding=value, offset=archive_at,
                            length=len(linked), sha256=digest(linked), before_raw_equal_bytes=before,
                            wrong_binding=invalid, wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
    report = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), inputs=sources,
                  wrapper_sha256=digest(wrapper), allocator_helpers=allocators, fixed_bindings=fixed,
                  helper_sections=evidence, witnesses=traces, baseline_misses=misses, records=records)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, required=True)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    outputs = generate(args.objects.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
