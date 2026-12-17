"""Rebuild the ThinLTO sysroot cohort using the locked collections harness."""
import argparse
from collections import defaultdict
from itertools import product
import json
from math import prod
from pathlib import Path
import re
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link" / "rebuild.py"))
A = runpy.run_path(str(HERE.parent / "RE-002-node115-alloc-vector-link" / "rebuild.py"))
C, S, digest, require = U["C"], U["S"], U["digest"], U["require"]


def canonical(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def inputs(deps, rows):
    requested = {(canonical(r["symbol"]), r["source_body_sha256"]) for r in rows}
    results = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        if "hl_w12_coll_lib" in path.name or "compiler_builtins" in path.name:
            continue
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = U["Object"](blob)
        for symbol, index in obj.functions.items():
            key = canonical(symbol), digest(obj.section(index))
            if key in requested:
                require(key not in results, "ambiguous source member")
                results[key] = obj, index
    return results


def options(resolver, obj, kind, ref):
    choices = resolver.options(obj, kind, ref)
    if choices:
        return choices
    name = ref[0] or obj.sections[ref[1]].removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
    name = canonical(name)
    if name in resolver.anchors and kind in (2, 4, 9):
        target = resolver.verify_anchor(name)
        return sorted(resolver.slots[target]) if kind == 9 else [target]
    return []


def generate(deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong #115 ELF")
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    source = (U["THIN"] / "bodies.bin").read_bytes()
    previous = json.loads((U["LAYOUT"] / "linked-comparison.json").read_bytes())
    prior = {r["id"] for r in previous["records"]}
    data = json.loads(thin)
    rows = [r for r in data["records"] if r["dependency"] in ("rust-core", "rust-std", "rust-alloc")
            and r["relocations"] and f'node115-thinlto-{r["start"]:x}' not in prior]
    members = inputs(deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, helpers = A["index_node"](node, wrapper)
    anchors = U["anchor_table"](json.loads(std), data)
    resolver = U["Resolver"](node, anchors, read, fixed["_Unwind_Resume"])
    for name, slot in fixed.items():
        if name.startswith("_rjem_"):
            require(not resolver.slots[name], "conflicting allocator slots")
            resolver.slots[name].append(slot)
    archive, search = bytearray(), bytearray()
    accepted, finite, missing, deferred = [], [], [], []
    for row in sorted(rows, key=lambda r: r["start"]):
        va = row["start"]
        identifier = f"node115-thinlto-{va:x}"
        key = canonical(row["symbol"]), row["source_body_sha256"]
        if key not in members:
            missing.append(identifier)
            continue
        obj, index = members[key]
        raw = obj.section(index)
        off = row["source_offset"]
        refs = sorted(obj.fields[index])
        require(raw == source[off:off + row["end"] - va] and
                [f[:3] for f in refs] == [(r["offset"], r["kind"], r["addend"]) for r in row["relocations"]],
                "prior ThinLTO template or relocation table differs")
        selected, fields = {}, []
        for offset, kind, addend, ref in refs:
            selected.setdefault((kind, ref), len(selected))
            fields.append((offset, kind, addend, selected[kind, ref]))
        choices = [options(resolver, obj, kind, ref) for kind, ref in selected]
        count = prod(map(len, choices))
        if not 1 <= count <= 256:
            deferred.append(identifier)
            continue
        trials = {U["place"](raw, fields, va, values): values for values in product(*choices)}
        require(len(trials) == count, "duplicate candidate output")
        native = read(row)
        require(native in trials, "no candidate reproduced " + identifier)
        bindings = trials[native]
        linked = U["place"](raw, fields, va, bindings)
        wrong = fixed["memcpy"] if bindings[0] == fixed["memcmp"] else fixed["memcmp"]
        control = U["place"](raw, fields, va, (wrong, *bindings[1:]))
        require(linked == native and control != native, "comparison or corruption control")
        code, records = (archive, accepted) if count == 1 else (search, finite)
        references = [dict(symbol=n or obj.sections[i], value=v, size=l, candidates=choices[j])
                      for (_, (n, i, v, l)), j in selected.items()]
        records.append(dict(id=identifier, source_symbol=key[0], dependency=row["dependency"], offset=len(code),
                            length=len(raw), sha256=digest(linked), before_raw_equal_bytes=sum(
                                a == b for a, b in zip(raw, native)), fields=fields, references=references,
                            bindings=bindings, candidates=count,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(control, native))))
        code.extend(linked)
    require((len(accepted), len(finite), len(missing), len(deferred)) == (64, 12, 108, 89), "cohort")
    results = {}
    for name, code, records in (("linked", archive, accepted), ("finite", search, finite)):
        report = dict(target_sha256=S["TARGET"], census_sha256=digest(thin), sysroot_sha256=digest(std),
                      linked_sha256=digest(code), bytes=len(code),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if name == "linked":
            report.update(allocator_helpers=helpers, wrapper_sha256=digest(wrapper), fixed_bindings=fixed,
                          anchors=resolver.used, unrepresented=missing, deferred=deferred)
        report["records"] = records
        results[name + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
        results[name + "-code.bin"] = bytes(code)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        results = generate(deps.resolve(), args.cc)
    for name, data in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, f"{name} differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
