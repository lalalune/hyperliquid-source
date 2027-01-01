"""Independently bind named GOT and PLT references in Wave 20 Rust functions."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
A = runpy.run_path(str(HERE.parent / "RE-002-node115-alloc-vector-link" / "rebuild.py"))
C, digest, require = A["CENSUS"], A["digest"], A["require"]
CENSUS = "RE-001-node115-wave20-unattributed-{}-census"
TRIPLE = "x86_64-unknown-linux-gnu"
OWNER = {"core": r"_ZN4core|_RINvNtCsgEmfK2I1SDS_4core",
         "alloc": r"_ZN(5alloc|[0-9]+_\$LT\$alloc\.\.)"}


def build(harness, output):
    env = dict(os.environ, CARGO_TARGET_DIR=str(output), RUSTFLAGS="-C save-temps")
    env.setdefault("CARGO_BUILD_JOBS", "3")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", str(harness / "Cargo.toml"),
                    "--profile", "release", "--target", TRIPLE, "--offline", "--locked"],
                   env=env, check=True)
    return output / TRIPLE / "release/deps"


def inputs(root):
    sources, rows, seen = {}, [], set()
    for band in "ab":
        packet = root / CENSUS.format(band)
        listing, code = [(packet / f).read_bytes() for f in ("windows.json", "bodies.bin")]
        data = json.loads(listing)
        require(data["target_sha256"] == A["TARGET"] and
                digest(code) == data["bodies_sha256" if band == "a" else "bodies_bin_sha256"],
                "wrong original Wave 20 evidence")
        sources[packet.name] = dict(windows_sha256=digest(listing), bodies_sha256=digest(code))
        for index, (window, r) in enumerate(zip(data["windows"], data["records"], strict=True)):
            if window["dependency"] not in ("rust-alloc", "rust-core", "rust-std"):
                continue
            va, end = r["start"], r["end"]
            require(window["id"] == f"node115-w20-unattributed-{band}-{va:x}" and
                    window["start"] == va and window["end"] == end and va not in seen and
                    window["relocations"]["pointer"] == ["records", index, "relocations"],
                    "original window or record pointer")
            seen.add(va)
            offset = r["source_offset"]
            raw = code[offset:offset + end - va]
            require(digest(raw) == r["source_body_sha256"] == window["source"]["body_sha256"] and
                    window["source"]["offset"] == offset, "original body")
            fields = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
            require(all(f["width"] == 4 for f in r["relocations"]), "relocation width")
            rows.append((band, window, r, (digest(raw), fields), raw))
    return sources, rows


def compiler_templates(deps, keys):
    templates = defaultdict(set)
    for path in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        selected = []
        for aliases, code, fields in C["object_functions_xindex"](blob):
            key = digest(code), tuple(sorted(fields))
            if key in keys:
                names = [re.sub(r"\.llvm\.\d+$", "", name) for name in aliases]
                selected.append((key, code, names))
        by_name = A["names_by_function"](blob, {n for _, _, names in selected for n in names})
        for key, code, names in selected:
            for name in names:
                if name in by_name:
                    refs = tuple(by_name[name])
                    require(tuple(f[:3] for f in refs) == key[1], "compiler relocation shape")
                    templates[key].add((name, refs, code))
    return templates


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "wrong #115 ELF")
    sources, rows = inputs(root)
    templates = compiler_templates(deps, {t[3] for t in rows})
    wrapper = A["rallocx_wrapper"](deps, cc)
    body, fixed, helpers = A["index_node"](node, wrapper)
    code, records, skipped, failures = bytearray(), [], defaultdict(list), []
    witnesses = {}
    for band, window, r, key, raw in sorted(rows, key=lambda x: x[1]["start"]):
        identifier = window["id"]
        options = [(n, f, b) for n, f, b in templates.get(key, ())
                   if re.match(OWNER.get(r["crate"], r"(?!)"), n)
                   and (band == "a" or n == r["source_symbol"])]
        if not options:
            skipped["missing_source"].append(identifier)
            continue
        if len({f for _, f, _ in options}) != 1:
            skipped["ambiguous_symbols"].append(identifier)
            continue
        name, fields, compiled = min(options)
        require(raw == compiled, "compiler instructions differ")
        if not fields or any(f[3] not in fixed for f in fields):
            skipped["unresolved_reference"].append(identifier)
            continue
        va = window["start"]
        prediction = A["place"](compiled, fields, va, fixed)
        first = fields[0][3]
        other = fixed["memcpy" if first == "memcmp" else "memcmp"]
        wrong = A["place"](compiled, fields, va, {**fixed, first: other})
        target = body(window)
        if prediction != target:
            failures.append(dict(id=identifier, predicted_sha256=digest(prediction),
                                 differing_offsets=[i for i, (x, y) in enumerate(zip(prediction, target)) if x != y]))
            continue
        before = sum(a == b for a, b in zip(compiled, target))
        require(before == r["raw_equal_bytes"] < len(compiled) and wrong != target,
                "prior comparison or control")
        witness = dict(aliases=sorted(n for n, _, _ in options), fields=fields)
        token = digest(json.dumps(witness, sort_keys=True).encode())
        witnesses[token] = witness
        records.append(dict(id=identifier, dependency=window["dependency"], source_symbol=name,
                            prior_symbol=r["source_symbol"], source_sha256=digest(compiled), witness=token,
                            offset=len(code), length=len(prediction), sha256=digest(prediction),
                            before_raw_equal_bytes=before,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        code.extend(prediction)
    require(len(rows) == 4294 and len(records) == 1356 and not failures, "independent cohort")
    report = dict(target_sha256=A["TARGET"], inputs=sources, allocator_helpers=helpers,
                  wrapper_sha256=digest(wrapper), fixed_bindings=fixed, linked_sha256=digest(code),
                  bytes=len(code), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  skipped=skipped, failures=failures, witnesses=witnesses, records=records)
    return {"linked-code.bin": bytes(code),
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or build(root / CENSUS.format("b") / "harness", Path(tmp))
        outputs = generate(root, deps.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
