#!/usr/bin/env python3
"""Static Linux x86-64 #115 Liquidate action entry, code, frame and replay checks."""
import argparse
import importlib.util
import json
import platform

import capstone
import elftools

from build import HERE, PRIOR, SOURCES, build, check, replay, sha, uw
from compare import SHA, toolchain
from differential import exercise
from operands import ROUTES, SIZES, table
from proof import SHARD, bp, decode, plt, proof, shard

MATCHED = ("central",)


def prior():
    spec = importlib.util.spec_from_file_location("liquidate_parent", PRIOR/"verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def negatives(root, image):
    start = ROUTES["central"][0]
    alt = ("handler.rs",
           "for (&key, assets) in rows.iter() {\n                let vaults = &ctx.vaults;",
           "let vaults = &ctx.vaults;\n            for (&key, assets) in rows.iter() {")
    results = {}
    for name, mutation, units in (("before_loop", alt, None), ("sixteen_units", None, 16)):
        trial, _, report = build(root, "central", mutation, units)
        cause = uw.cause(trial.frame(), image.frame(start))
        result = bp.compare(trial.code(), image.body(start, SIZES["central"]),
                            trial.record()["fields"])
        count = len(result["non_relocation_difference_offsets"])
        if mutation:
            check(cause == "equal" and count > 0, "borrow control")
        else:
            check(cause == "padding" and result["relocation_qualified"], "CFA padding control")
        report.update(comparison=result, unwind=cause)
        print("rejected", name, "fixed differences", count, "unwind", cause)
        results[name] = report
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    def verify(path, text):
        if not isinstance(text, str):
            text = json.dumps(text, indent=2, sort_keys=True)+"\n"
        raw = text.encode()
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, "record drift in "+path.name)
        print(path.name, sha(raw), flush=True)

    print(HERE.name, "Linux x86-64 #115", SHA)
    print("Python", platform.python_version(), "Capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    root, _, host = toolchain()
    check(host == "x86_64-unknown-linux-gnu", "run on Linux x86-64 for native Rust replay")
    base = prior()
    image, memory = base.target()
    calls, switches = base.callers(image, memory), base.switches(image, memory)
    for route, (start, *_) in ROUTES.items():
        check(len([c for c in calls if c["destination"] == start]) == 2, "entry xrefs")
        decode(start, image.body(start, SIZES[route]), table(route))
    machine, vectors, stats = exercise(base, image, memory)
    compiler, records, native = {}, [], []
    for route in MATCHED:
        fn, found, report = build(root, route)
        check(report == build(root, route)[2], "two clean compiler builds")
        print(route, "two independent Rust object builds agree")
        compiler[route] = report
        start = ROUTES[route][0]
        hit = {v-start for v in machine.by_route[route] if start <= v < start+SIZES[route]}
        records.append(proof(route, image, memory, fn, found, report, hit))
        verify(HERE/f"{route}.hex", fn.code().hex()+"\n")
        native.append(replay(root, route, vectors))
    for change, expected in [
        (("handler.rs", "r.len() > 10_000", "r.len() >= 10_000"), "outer_10000"),
        (("handler.rs", "assets.len() > 10_000", "assets.len() >= 10_000"), "inner_10000"),
        (("l1/src/dex_registry/clearinghouses.rs", "index / 10_000", "index / 10_001"),
         "isolated_120000"),
        (("admission.rs", "present(&state.allowed, &candidate).is_none()",
          "present(&state.allowed, &candidate).is_some()"), "empty_group"),
    ]:
        native.append(replay(root, "central", vectors, change, expected))
    controls = negatives(root, image)
    sources = {n: sha((HERE/n).read_bytes()) for n in SOURCES}
    verify(HERE/"records.json", dict(
        target_sha256=SHA, source_sha256=sources, prior_oracle_sha256=sha((PRIOR/"oracle.py").read_bytes()),
        calls=calls, switches=switches, unwind_resume=plt(image), static_trials=stats,
        compiler=compiler, records=records, native=native, identical_builds=2,
        alternatives=controls))
    verify(SHARD, shard(records))
    print(len(records), "complete Liquidate handler FDEs, relocation-qualified code and equal unwind.")
    print("No full component or linked-image claim.")


if __name__ == "__main__":
    main()
