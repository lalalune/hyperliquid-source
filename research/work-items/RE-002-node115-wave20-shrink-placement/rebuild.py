"""Enumerate exact Rust VecDeque shrink guard placements without independent credit."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-node115-wave20-alloc-drop-link"
W = runpy.run_path(str(BASE / "rebuild.py"))
V = runpy.run_path(str(HERE.parent / "RE-002-node115-vecdeque-growth-link" / "rebuild.py"))
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link" / "rebuild.py"))
C, A, digest, require = W["C"], W["A"], W["digest"], W["require"]
CALLER = "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$9shrink_to17h"
GUARD = "_ZN125_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$..shrink_to..Guard"


def source_sections(deps):
    result = defaultdict(set)
    for path in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or GUARD.encode() not in blob:
            continue
        selected = []
        for symbols, raw, geometry in C["object_functions_xindex"](blob):
            names = [re.sub(r"\.llvm\.\d+$", "", n) for n in symbols]
            if any(n.startswith((CALLER, GUARD)) for n in names):
                selected.append((names, raw, geometry))
        fields = A["names_by_function"](blob, {n for names, _, _ in selected for n in names})
        for names, raw, geometry in selected:
            matches = {tuple(fields[n]) for n in names if n in fields}
            if not matches:
                continue
            refs, = matches
            require([f[:3] for f in refs] == sorted(geometry), "compiler field geometry")
            for name in names:
                result[name].add((raw, refs))
    return result


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "wrong node #115")
    sources, rows = W["inputs"](root)
    data = (BASE / "linked-comparison.json").read_bytes()
    previous = json.loads(data)
    require(sources == previous["inputs"], "Wave 20 inputs changed")
    placed = {int(r["id"].split("-")[-1], 16): r for r in previous["records"]}
    rows = [(x, r, key, code) for band, x, r, key, code in rows
            if band == "b" and r["source_symbol"].startswith(CALLER)]
    symbols = source_sections(deps)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, helpers, _, frames, body, read = V["target"](node, wrapper)
    extents = defaultdict(list)
    for va, end in frames.items():
        extents[end - va].append(va)
    guards, cases = {}, []
    for window, r, key, raw in sorted(rows, key=lambda t: t[0]["start"]):
        name = r["source_symbol"]
        (compiled, refs), = symbols[name]
        require(window["start"] not in placed and compiled == raw and tuple(f[:3] for f in refs) == key[1],
                "shrink caller template or overlap")
        guard, = [f[3] for f in refs if f[3].startswith(GUARD)]
        require(all(kind == (4 if n in (guard, A["UNWIND"]) else 9) and addend == -4
                    for _, kind, addend, n in refs), "shrink call kind")
        if guard not in guards:
            (source, fields), = symbols[guard]
            require({f[3] for f in fields} == {"memcpy", "memmove"}, "guard references")
            candidates = sorted(va for va in extents[len(source)]
                                if A["place"](source, fields, va, fixed) == body(va))
            require(1 < len(candidates) <= 256, "ambiguous guard placement expected")
            guards[guard] = dict(source_sha256=digest(source), fields=fields, length=len(source),
                                 extents_considered=len(extents[len(source)]), candidates=candidates)
        cases.append((window, r, compiled, refs, guard))
    records, archive, used = [], bytearray(), set()
    for window, r, raw, refs, guard in cases:
        va = window["start"]
        options = guards[guard]["candidates"]
        trials = {U["place"](raw, refs, va, {**fixed, guard: address}): address for address in options}
        require(len(trials) == len(options), "duplicate prediction")
        target = read(window)
        chosen = trials[target]
        helper = placed[chosen]
        require(chosen not in used and helper["sha256"] == digest(body(chosen)) and
                helper["source_sha256"] == guards[guard]["source_sha256"], "unexpected guard")
        used.add(chosen)
        result = U["place"](raw, refs, va, {**fixed, guard: chosen})
        alternate = next(address for address in options if address != chosen)
        wrong = U["place"](raw, refs, va, {**fixed, guard: alternate})
        before = sum(a == b for a, b in zip(raw, target))
        require(before == r["raw_equal_bytes"] and result == target and wrong != target, "control")
        records.append(dict(id=window["id"], source_symbol=r["source_symbol"], dependency=window["dependency"],
                            source_sha256=digest(raw), fields=refs, guard=guard, candidates=len(options),
                            selected_guard=chosen, guard_id=helper["id"], control_guard=alternate,
                            offset=len(archive), length=len(result), sha256=digest(result),
                            before_raw_equal_bytes=before,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        archive.extend(result)
    require(len(records) == 199 and len(guards) == 12 and sum(r["candidates"] for r in records) == 7052,
            "finite placement cohort")
    report = dict(target_sha256=A["TARGET"], inputs=sources, prior_sha256=digest(data),
                  allocator_helpers=helpers, wrapper_sha256=digest(wrapper), fixed_bindings=fixed,
                  linked_sha256=digest(archive), bytes=len(archive), independent=False,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), guards=guards,
                  records=records)
    return {"finite-code.bin": bytes(archive),
            "finite-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--deps", type=Path)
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
