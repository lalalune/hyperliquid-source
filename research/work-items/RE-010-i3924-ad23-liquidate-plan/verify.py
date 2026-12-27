#!/usr/bin/env python3
"""RE-010 #3924. Verify the Linux x86-64 #115 Liquidate plan compiler object."""
import argparse
import importlib.util
import json
import platform

import capstone
import elftools

from build import HERE, PRIOR, SOURCES, ALTERNATIVES, build, replay, check, sha, uw
from differential import START, LENGTH, exercise
from proof import SHARD, bp, proof, shard
from compare import SHA, toolchain


def prior():
    spec = importlib.util.spec_from_file_location("liquidate_parent", PRIOR/"verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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
    calls = [v for v in base.callers(image, memory) if v["destination"] == START]
    check(len(calls) == 3, "plan callers")
    vectors, hit, traces = exercise(image, memory)
    verify(HERE/"vectors.tsv", vectors)
    fn, found, compiler = build(root)
    evidence = proof(image, memory, fn, found, hit)
    check(compiler == build(root)[2], "two independent compiler builds")
    print("two independent Rust object builds agree")
    negative = {}
    for name, mutation in ALTERNATIVES.items():
        trial, _, report = build(root, mutation)
        equal = uw.cause(trial.frame(), image.frame(START))
        report.update(unwind=equal)
        if name == "ring_first":
            result = bp.compare(trial.code(), image.body(START, LENGTH), trial.record()["fields"])
            check(equal == "equal" and len(result["non_relocation_difference_offsets"]) == 12,
                  "iterator order control")
            report.update(comparison=result)
        else:
            check(len(trial.code()) == 1848 and equal == "range"
                  and len(trial.frame()["sites"]) == 20, "constructor control")
        print("rejected codegen trial", name, len(trial.code()), "bytes",
              len(trial.frame()["sites"]), "LSDA spans")
        negative[name] = report
    native = [replay(root, vectors)]
    for old, new, expected in [
        ("if repeated {", "if repeated && false {", "explicit_default"),
        ("Error::RepeatedAsset(n)", "Error::RepeatedAsset(n+1)", "repeated_asset"),
        ("rows.len() < 64", "rows.len() < 63", "assets_64"),
        ("liquidators.push(key)", "liquidators.insert(0, key)", "empty_group"),
    ]:
        native.append(replay(root, vectors, (old, new), expected))
    origins = {n: sha((HERE/n).read_bytes()) for n in SOURCES}
    prior_hashes = {"oracle.py": sha((PRIOR/"oracle.py").read_bytes())}
    verify(HERE/"rebuilt.hex", fn.code().hex()+"\n")
    verify(HERE/"records.json", dict(
        target_sha256=SHA, source_sha256=origins, prior_sha256=prior_hashes, callers=calls,
        traces=traces, native=native, records=[evidence], compiler=compiler,
        identical_builds=2, alternatives=negative))
    verify(SHARD, shard(evidence))
    print("One additional complete Liquidate FDE with relocation-qualified code and equal unwind.")
    print("Three action handlers remain unmatched. No full-scope gate.")


if __name__ == "__main__":
    main()
