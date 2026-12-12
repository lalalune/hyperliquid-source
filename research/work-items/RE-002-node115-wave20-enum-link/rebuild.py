"""Check Wave 20 Rust drop glue using disjoint BTree iterator calls."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-mono-link/rebuild.py"))
W, A, U, S, C = (M[k] for k in ("W", "A", "U", "S", "C"))
digest, require, place = U["digest"], U["require"], U["place"]
METHOD = "_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h"
FREE = "_rjem_sdallocx"


def helpers(root, read):
    """Keep original helper qualification and independent placements distinct."""
    selected, meta = M["select"](root)
    mono = {x["id"]: (x, raw) for x, r, raw, _ in selected if r["symbol"].startswith(METHOD)}
    listing = (M["HERE"] / "linked-comparison.json").read_bytes()
    prior = json.loads(listing)
    archive = (M["HERE"] / "linked-code.bin").read_bytes()
    require(prior["target_sha256"] == S["TARGET"] and digest(archive) == prior["linked_sha256"],
            "earlier mono report")
    result = {}
    for r in prior["records"]:
        if r["id"] not in mono:
            continue
        x, raw = mono[r["id"]]
        va = x["start"]
        fields = r["fields"]
        refs = [n for _, k, _, n in fields if k == 2]
        bindings = {**prior["fixed_bindings"], **dict(zip(refs, r["locations"], strict=True))}
        code = place(raw, fields, va, bindings)
        start = r["offset"]
        require(digest(raw) == r["source_sha256"] and r["source_symbol"].startswith(METHOD)
                and code == archive[start:start + r["length"]] == read(x) and digest(code) == r["sha256"],
                "original full helper")
        result[va] = dict(id=r["id"], source_sha256=digest(raw), linked_sha256=digest(code))
    require(len(result) == 206, "earlier helpers")
    older = M["older_callers"](selected, read)
    for r in older[METHOD[:-3]]:
        va = r["va"]
        require(va not in result and r["symbol"].startswith(METHOD), "duplicate helper")
        result[va] = dict(packet=r["packet"], symbol=r["symbol"], source_sha256=r["source_sha256"],
                          qualification="original relocation comparison")
    return result, dict(mono_sha256=meta["mono_sha256"], mono_linked_sha256=digest(listing))


def callers(root, deps, fixed):
    documents, rows = W["inputs"](root)
    enums = [(x, r, k, raw) for b, x, r, k, raw in rows if b == "b" and
             any(method in r["source_symbol"] for method in ("DequeOrMap", "MapOrDeque"))]
    templates = W["compiler_templates"](deps, {k for _, _, k, _ in enums})
    cohorts, outside = defaultdict(list), []
    for x, r, key, raw in enums:
        name = r["source_symbol"]
        require(x["dependency"] == "rust-core" and r["profiles"] == ["release"], "original scope")
        fields, = {fs for n, fs, b in templates[key] if n == name and b == raw}
        methods = {n for _, _, _, n in fields if n.startswith(METHOD)}
        if not methods:
            outside.append(x["id"])
            continue
        callee, = methods
        require(FREE in fixed and {n for _, _, _, n in fields} == {callee, FREE}, "references")
        for pos, kind, add, n in fields:
            require(kind == (4 if n == callee else 9) and add == -4 and raw[pos:pos + 4] == bytes(4),
                    "compiler operand")
        # Two regions around the two large BTree helper clusters above the band floor.
        region = "upper" if x["start"] >= 0x4800000 else "lower"
        cohorts[(region, name)].append((x, r, raw, fields, callee))
    require((len(enums), len(outside)) == (636, 117), "enum selection")
    return cohorts, documents, outside


def compiler_helpers(deps, names):
    # Concrete K,V probe implementations are an additional control on family attribution.
    templates = {}
    for p in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        blob = p.read_bytes()
        if not blob.startswith(b"\x7fELF") or b"dying_next" not in blob:
            continue
        for aliases, raw, _ in C["object_functions_xindex"](blob):
            for alias in aliases:
                name = re.sub(r"\.llvm\.\d+$", "", alias)
                if name in names:
                    rec = dict(bytes=len(raw), source_sha256=digest(raw))
                    require(templates.setdefault(name, rec) == rec, "compiler helper aliases")
    require(templates.keys() == names, "missing concrete helpers")
    return dict(sorted(templates.items()))


def anchors(group, fixed, read, options):
    """Select witnesses by function order, independently of their call contents."""
    if len(group) < 16:
        return [], None
    witnesses = []
    for i in (0, len(group) // 2, len(group) - 1):
        x, r, raw, fields, callee = group[i]
        va, target = x["start"], read(x)
        pos = [p for p, k, _, n in fields if k == 4 and n == callee]
        value, = {va + p + 4 + struct.unpack_from("<i", target, p)[0] for p in pos}
        require(value in options and place(raw, fields, va, {**fixed, callee: value}) == target,
                "held-out caller and allocator")
        witnesses.append(dict(id=x["id"], start=va, source_sha256=digest(raw), target_sha256=digest(target),
                              positions=pos, helper=value))
    observed = {w["helper"] for w in witnesses}
    return witnesses, next(iter(observed)) if len(observed) == 1 else None


def generate(root, deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocator = A["index_node"](node, wrapper)
    options, meta = helpers(root, read)
    cohorts, documents, outside = callers(root, deps, fixed)
    concrete = compiler_helpers(deps, {r[4] for group in cohorts.values() for r in group})
    source, pending, withheld = [], [], set()
    for (region, name), rows in sorted(cohorts.items()):
        rows.sort(key=lambda q: q[0]["start"])
        samples, predicted = anchors(rows, fixed, read, options)
        withheld.update(q["id"] for q in samples)
        slot = len(source)
        source.append(dict(region=region, source_symbol=name, count=len(rows), witnesses=samples,
                           prediction=predicted))
        for row in rows:
            if row[0]["id"] not in withheld:
                pending.append((row, slot, predicted))
    outputs = {"linked": (bytearray(), []), "finite": (bytearray(), [])}
    negatives, unresolved = [], []
    for (x, r, raw, fields, callee), slot, predicted in sorted(pending, key=lambda t: t[0][0]["start"]):
        va = x["start"]
        require(x["id"] not in withheld and va not in options, "caller overlap")

        def link(address, allocator_slot=fixed[FREE]):
            return place(raw, fields, va, {callee: address, FREE: allocator_slot})

        prediction = link(predicted) if predicted is not None else None
        target = read(x)
        if prediction == target:
            binding, label, count = predicted, "linked", 1
        else:
            if prediction is not None:
                changes = [i for i, (a, b) in enumerate(zip(prediction, target)) if a != b]
                negatives.append(dict(id=x["id"], predicted=predicted, predicted_sha256=digest(prediction),
                                      mismatch_offsets=changes))
            trials = {link(address): address for address in options}
            require(len(trials) == len(options), "duplicate placement")
            if target not in trials:
                unresolved.append(dict(id=x["id"], trials_sha256=digest(b"".join(sorted(trials)))))
                continue
            binding, label, count = trials[target], "finite", len(trials)
        code = link(binding)
        control = next(a for a in sorted(options) if a != binding)
        wrong, other = link(control), link(binding, fixed["memcmp"])
        before = sum(a == b for a, b in zip(raw, target))
        require(code == target and wrong != target and other != target and
                before == r["raw_equal_bytes"] < len(raw), "raw comparison or controls")
        archive, records = outputs[label]
        records.append(dict(id=x["id"], dependency=x["dependency"], source_symbol=r["source_symbol"],
                            source_sha256=digest(raw), fields=fields, cohort=slot, binding=binding,
                            same_unlinked_helper=concrete[callee]["source_sha256"] == options[binding]["source_sha256"],
                            candidates=count, offset=len(archive), length=len(code), sha256=digest(code),
                            before_raw_equal_bytes=before, wrong_binding=control,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                            wrong_allocator_mismatches=sum(a != b for a, b in zip(other, target))))
        archive.extend(code)
    require((len(withheld), len(outputs["linked"][1]), len(outputs["finite"][1]), len(negatives))
            == (45, 80, 394, 36) and not unresolved, "caller totals")
    require(all("linked_sha256" in options[r["binding"]] for r in outputs["linked"][1]),
            "independent caller helper")
    files = {}
    for label, (archive, records) in outputs.items():
        report = dict(target_sha256=S["TARGET"], linked_sha256=digest(archive), bytes=len(archive),
                      fixed_bindings=fixed, raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if label == "linked":
            report.update(inputs=documents, helpers=options, clusters=source, helper_inputs=meta,
                          outside=outside, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                          failed_predictions=negatives, concrete_helpers=concrete)
        else:
            report.update(unresolved=unresolved)
        report["records"] = records
        files[label + "-code.bin"] = bytes(archive)
        files[label + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or W["build"](root / W["CENSUS"].format("b") / "harness", Path(tmp))
        outputs = generate(root, deps.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
