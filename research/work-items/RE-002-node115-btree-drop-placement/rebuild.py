"""Enumerate iterator addresses for original node #115 BTreeMap and IntoIter drop sections."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
E = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-enum-link/rebuild.py"))
D = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-main-placement/rebuild.py"))
M, A, U, S, C = (E[k] for k in ("M", "A", "U", "S", "C"))
R, V = D["R"], D["V"]
require, digest, place = U["require"], U["digest"], U["place"]
BASE = "_ZN99_$LT$alloc..collections..btree..map.."
DROP = "$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
MAP, ITER = (BASE + t + DROP for t in ("BTreeMap", "IntoIter"))
NEXT, FREE = E["METHOD"], E["FREE"]


def iterators(root, read):
    # The enum replay intentionally uses only the independently linked Wave 20 helpers.
    # Include the three searched iterator implementations for this finite comparison.
    result, meta = E["helpers"](root, read)
    rows, _ = M["select"](root)
    source = {x["id"]: (x, raw) for x, r, raw, _ in rows if r["symbol"].startswith(NEXT)}
    listing = (M["HERE"] / "finite-comparison.json").read_bytes()
    report = json.loads(listing)
    archive = (M["HERE"] / "finite-code.bin").read_bytes()
    require(report["target_sha256"] == S["TARGET"] and report["linked_sha256"] == digest(archive),
            "finite input")
    for r in report["records"]:
        if r["id"] not in source:
            continue
        x, raw = source[r["id"]]
        refs = [n for _, k, _, n in r["fields"] if k == 2]
        bindings = {**report["fixed_bindings"], **dict(zip(refs, r["locations"], strict=True))}
        linked = place(raw, r["fields"], x["start"], bindings)
        start = r["offset"]
        require(digest(raw) == r["source_sha256"] and r["source_symbol"].startswith(NEXT)
                and linked == archive[start:start + r["length"]] == read(x)
                and digest(linked) == r["sha256"] and x["start"] not in result, "finite helper")
        result[x["start"]] = dict(id=x["id"], source_sha256=digest(raw), finite_sha256=digest(linked))
    require(len(result) == 249, "iterator set")
    return result, {**meta, "mono_finite_sha256": digest(listing)}


def sections(deps, rows):
    result = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"btree" not in obj:
            continue
        selected = [(S["symbol_name"](name), raw, fs)
                    for names, raw, fs in C["object_functions_xindex"](obj)
                    for name in names if name.startswith((MAP, ITER, NEXT))]
        named = A["names_by_function"](obj, {n for n, *_ in selected})
        local = R["local_sections"](obj, {n for n, fs in named.items() if any(not f[3] for f in fs)})
        for n, raw, fs in selected:
            if n not in named:
                continue
            fields = [(pos, k, a, ref or local[n, pos]) for pos, k, a, ref in named[n]]
            require(sorted(fs) == [f[:3] for f in fields] and n not in result, "compiler section")
            result[n] = raw, fields
    for r in rows:
        raw, fields = result[r["source_symbol"]]
        S["check_template"](r, raw, fields)
        require(digest(raw) == r["source_body_sha256"], "unlinked compiler hash")
    return result


def nested(frames, body, helpers, measured):
    """Find iterator destructors without examining any of the measured caller operands."""
    selected = []
    for v, end in frames.items():
        if v in measured or v in helpers or not 100 <= end - v <= 4096:
            continue
        raw = body(v)

        def known(pos):
            return raw[pos] == 0xe8 and v + pos + 5 + struct.unpack_from("<i", raw, pos + 1)[0] in helpers

        if not any(known(i) for i in range(32)):
            continue
        if sum(known(i) for i in range(len(raw) - 4)) == 2:
            selected.append(v)
    result = {}
    with tempfile.TemporaryDirectory() as tmp:
        for v, (direct, indirect, _) in D["disassemble"](selected, body, Path(tmp)):
            address, = direct.keys() & helpers.keys()
            calls = direct[address]
            first = min(pc for ls in direct.values() for pc in ls)
            require(len(calls) == 2 and calls[0] == first and first - v < 32, "iterator calls")
            result[v] = dict(length=len(body(v)), sha256=digest(body(v)), iterator=address, calls=calls)
    require(len(result) == 233, "nested iterator set")
    return result


def generate(root, deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    census = (A["COLL"] / "census.json").read_bytes()
    rows = [r for r in json.loads(census)["windows"] if r["source_symbol"].startswith((MAP, ITER))]
    require(sum(r["source_symbol"].startswith(MAP) for r in rows) == 280 and len(rows) == 292 and all(r["dependency"] == "rust-alloc" for r in rows), "caller set")
    source = sections(deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocator, slots, frames, body, read = V["target"](node, wrapper)
    helpers, meta = iterators(root, read)
    measured = {r["start"] for r in rows}
    nested_drops = nested(frames, body, helpers, measured)
    require(not measured & helpers.keys(), "iterator overlap")
    archive, records, misses = bytearray(), [], []
    for row in sorted(rows, key=lambda x: x["start"]):
        va, symbol = row["start"], row["source_symbol"]
        raw, fields = source[symbol]
        method, = {n for _, _, _, n in fields if n != FREE}
        require(method.startswith((NEXT, ITER)), "callee family")
        for pos, kind, add, n in fields:
            require(raw[pos:pos + 4] == bytes(4) and add == -4 and kind == (9 if n == FREE else 4),
                    "source relocation")
        inner, lower = source[method]
        if method.startswith(ITER):
            require(len([f for f in lower if f[3].startswith(NEXT)]) == 2, "iterator probe")
            options = nested_drops
        else:
            options = helpers

        def trial(value):
            return place(raw, fields, va, {method: value, FREE: fixed[FREE]})

        near = [v for v in options if abs(v - va) < 1 << 20]
        local = {trial(v): v for v in near}
        all_trials = {trial(v): v for v in options}
        target = read(row)
        require(target in all_trials and len(all_trials) == len(options), "unique caller result")
        if target not in local:
            misses.append(dict(id=row["id"], local_count=len(local), local_sha256=digest(b"".join(sorted(local)))))
        value = all_trials[target]
        linked = trial(value)
        control = next(v for v in sorted(options) if v != value)
        wrong = trial(control)
        before = sum(a == b for a, b in zip(raw, target))
        require(before == row["raw_equal_bytes"] and linked == target and wrong != target,
                "raw comparison or control")
        helper_source = helpers.get(value, {}).get("source_sha256")
        records.append(dict(id=row["id"], source_symbol=symbol, source_sha256=digest(raw),
                            dependency=row["dependency"], fields=fields, binding=value, candidates=len(options),
                            concrete_helper_sha256=digest(inner),
                            same_unlinked_helper=digest(inner) == helper_source if helper_source else None,
                            offset=len(archive), length=len(linked), sha256=digest(linked),
                            before_raw_equal_bytes=before, wrong_binding=control,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(linked)
    report = dict(target_sha256=S["TARGET"], census_sha256=digest(census), linked_sha256=digest(archive),
                  helper_inputs=meta, fixed_bindings=fixed, wrapper_sha256=digest(wrapper),
                  allocator_helpers=allocator, bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  iterators=helpers, nested_candidates=nested_drops, local_misses=misses, records=records)
    return {"finite-code.bin": bytes(archive),
            "finite-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--deps", type=Path, help="saved collection census build artifacts")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        result = generate(args.evidence_root.resolve(), deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
