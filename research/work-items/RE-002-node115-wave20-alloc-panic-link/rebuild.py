"""Replay original Wave 20 A compiler symbols, including panic_in_cleanup."""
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
BASE = HERE.parent / "RE-002-node115-wave20-alloc-drop-link"
W = runpy.run_path(str(BASE / "rebuild.py"))
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link" / "rebuild.py"))
A, C, require, digest = W["A"], W["C"], W["require"], W["digest"]
PANIC = "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"
CROSS = {"thinlto_sv1", "thinlto_sv2", "thinlto_w2b", "thinlto_w3_revm41"}
HARNESSES = CROSS | {"hl_w17_conc", "rt_cli_regex_par_crypto", "w20a_sweep1", "w5_http_h2_tokio_rpc",
                    "w6_log4rs_chrono_hyper16", "w6_rayon_hashbrown_indexmap_alloc",
                    "w7_stdlib_sort_btree_deque", "w7_tokio_tower_openssl_net", "w7e_btree_sort_grid2",
                    "w8c_btree_layout_drop_and_deque"}


def build(harness, output):
    env = dict(os.environ, RUSTFLAGS="-C save-temps")
    env.setdefault("CARGO_BUILD_JOBS", "2")
    for name in sorted(HARNESSES):
        env["CARGO_TARGET_DIR"] = str(output / name)
        flags = ["--target", W["TRIPLE"]] if name in CROSS else []
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", *flags,
                        "--manifest-path", str(harness / name / "Cargo.toml")], env=env, check=True)


def named_sections(directory, wanted):
    files = sorted(directory.glob("*.rcgu.o"))
    require(files, f"missing offline compiler objects under {directory}")
    names = {n.encode() for n in wanted}
    results = defaultdict(set)
    for p in files:
        with p.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            blob = b"\x7fELF" + stream.read()
        if not any(n in blob for n in names):
            continue
        refs = A["names_by_function"](blob, wanted)
        if not refs:
            continue
        for symbols, raw, geometry in C["object_functions_xindex"](blob):
            for symbol in symbols:
                name = re.sub(r"\.llvm\.\d+$", "", symbol)
                if name not in refs:
                    continue
                fields = tuple(refs[name])
                require(tuple(f[:3] for f in fields) == tuple(sorted(geometry)), "object relocations")
                results[name, (digest(raw), tuple(sorted(geometry)))].add((raw, fields))
    return results


def generate(root, objects, overlay, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "wrong node #115")
    docs, rows = W["inputs"](root)
    base = (BASE / "linked-comparison.json").read_bytes()
    previous = json.loads(base)
    require(previous["inputs"] == docs, "Wave 20 inputs changed")
    done = {r["id"] for r in previous["records"]}
    rows = [(window, r, key, raw) for band, window, r, key, raw in rows
            if band == "a" and window["id"] not in done]
    templates, provenance = {}, {}
    for h in sorted(HARNESSES):
        suffix = Path(h) / (W["TRIPLE"] if h in CROSS else "") / "release/deps"
        alternate = overlay / suffix if overlay else None
        deps = alternate if alternate and any(alternate.glob("*.rcgu.o.rcgu.o")) else objects / suffix
        wanted = {r["source_symbol"] for _, r, _, _ in rows if r["harness"] == h}
        templates[h] = named_sections(deps, wanted)
        harness = root / W["CENSUS"].format("a") / "harness" / h
        provenance[h] = {name: digest((harness / name).read_bytes()) for name in ("Cargo.toml", "Cargo.lock")}
        if h == "hl_w17_conc":
            wrapper = A["rallocx_wrapper"](deps, cc)
    body, fixed, helpers = A["index_node"](node, wrapper)
    anchors = U["anchor_table"](*(json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, body, fixed["_Unwind_Resume"])
    fixed[PANIC], = resolver.slots[resolver.verify_anchor(PANIC)]
    records, deferred, archive = [], defaultdict(list), bytearray()
    for window, r, key, raw in sorted(rows, key=lambda t: t[0]["start"]):
        h, name, identifier = r["harness"], r["source_symbol"], window["id"]
        if h not in HARNESSES:
            deferred["other_harness"].append(identifier)
            continue
        candidates = templates[h].get((name, key), ())
        if len(candidates) != 1:
            deferred["missing_or_ambiguous"].append(identifier)
            continue
        (compiled, fields), = candidates
        require(compiled == raw, "unlinked A body differs")
        if not fields or any(f[3] not in fixed for f in fields):
            deferred["other_references"].append(identifier)
            continue
        va = window["start"]
        mapped = A["place"](compiled, fields, va, fixed)
        invalid = A["place"](compiled, fields, va, {**fixed, fields[0][3]: fixed["memcmp"]})
        target = body(window)
        before = sum(a == b for a, b in zip(compiled, target))
        require(mapped == target and before == r["raw_equal_bytes"] < len(mapped) and invalid != target,
                "comparison or corruption control " + identifier)
        records.append(dict(id=identifier, dependency=window["dependency"], source_symbol=name,
                            source_sha256=digest(compiled), harness=h, fields=fields, offset=len(archive),
                            length=len(mapped), sha256=digest(mapped), before_raw_equal_bytes=before,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(invalid, target))))
        archive.extend(mapped)
    require(len(rows) == 1059 and len(records) == 415, "A cohort or compiler evidence missing")
    report = dict(target_sha256=A["TARGET"], prior_sha256=digest(base), inputs=docs, provenance=provenance,
                  allocator_helpers=helpers, wrapper_sha256=digest(wrapper), fixed_bindings=fixed,
                  anchors=resolver.used, linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  deferred=deferred, records=records)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        objects = args.objects or Path(tmp)
        if not args.objects:
            build(root / W["CENSUS"].format("a") / "harness", objects)
        outputs = generate(root, objects.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
