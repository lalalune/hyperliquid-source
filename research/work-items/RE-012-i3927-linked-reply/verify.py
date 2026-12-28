# SPDX-License-Identifier: MIT
"""Build without the target, then compare the objects and the final linked ELF."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys

from stage import HERE, OLD, ROOT, need

sys.path.insert(0, str(ROOT / "tools"))
import compile_probe as compiler  # noqa: E402
import link_check  # noqa: E402
import unwind_compare_115 as uw  # noqa: E402


def manifest():
    names = {"README.md", "backend.py", "stage.py", "schedule.py", "compile_probe.py",
             "linked.rs", "link_check.py", "local_replay.py", "verify.py", "Cargo.lock",
             "replay.sh", "functions.tsv", "reply.bin", "offline.log",
             "cache_release.py", "owners.py", "owners.tsv"}
    rows = (HERE / "MANIFEST.sha256").read_text().splitlines()
    hashes = {name: h for h, name in (s.split("  ") for s in rows)}
    need(len(rows) == len(names) and hashes.keys() == names, "manifest membership")
    for name, h in hashes.items():
        need(sha256((HERE / name).read_bytes()).hexdigest() == h, name)


def exact(report):
    # Even the close Rust control has the correct extent, references and
    # unwind. It is essential to check the other bytes too.
    have = bytes.fromhex(report["compiler"]["body"])
    target = bytes.fromhex(report["target"])
    fields = report["model_fields"]
    need(len(have) == len(target) == 1729, "reply extent")
    need(fields == report["target_fields"] and len(fields) == 19, "reference order")
    need(report["frames"][0] == report["frames"][1], "different unwind")
    skip = {i for off, _, _ in fields for i in range(off, off + 4)}
    need(len(skip) == 76 and all(have[i] == 0 for i in skip), "nonzero compiler field")
    need(all(have[i] == target[i] for i in range(len(have)) if i not in skip), "fixed byte")


def compare_object(name, data, prior, target, machine):
    obj = uw.Object(data)
    report, placed = prior["compare"](target, obj)
    raw = bytes.fromhex(report["compiler"]["body"])
    native = bytes.fromhex(report["target"])
    frames = report["frames"]
    fields = report["model_fields"]
    need(all(raw[o:o + 4] == bytes(4) for o, _, _ in fields), "compiler field")
    count = report["raw_equal"]
    print(name, len(raw), "bytes", count, "raw", report["instructions"][1], "instructions",
          "unwind", frames[0] == frames[1])
    if name == "scheduled":
        exact(report)
        need(report["instructions"] == [410, 410] and count == 1665, "scheduled result")
        need((HERE / "reply.bin").read_bytes() == raw, "unplaced object changed")
    else:
        try:
            exact(report)
        except ValueError:
            pass
        else:
            raise ValueError(f"unexpected positive control {name}")
        if name == "borrow":
            need(fields == report["target_fields"] and frames[0] == frames[1], "borrow control")
            need(count == 1575, "same-length control drift")
    if name in ("scheduled", "rust", "borrow"):
        result, cases = prior["replay"](machine, native, placed, frames)
        need(cases == (OLD / "cases.jsonl").read_bytes(), "normal trace mismatch")
        reference = json.loads((OLD / "records.json").read_bytes())["replay"]
        need(result["faults"] == reference["faults"], "fault trace mismatch")
        print(name, result["normal"]["cases"], "returns", len(result["faults"]), "faults")
    return report


def compare(out, v, elf, rust, scheduled, negatives):
    prior = runpy.run_path(str(OLD / "verify.py"))
    target = uw.load_target()
    machine = prior["X"].load_image()
    native = v.Elf(v.TARGET)
    need(sha256(native.b).hexdigest() == v.TARGET_SHA256 == uw.SHA256, "target digest")
    print("node #115", uw.SHA256)
    compare_object("rust", rust, prior, target, machine)
    result = compare_object("scheduled", scheduled, prior, target, machine)
    need(set(negatives) == {"borrow", "span", "edge", "addresses", "order"}, "missing control")
    for key in sorted(negatives):
        compare_object(key, negatives[key], prior, target, machine)
    baseline = link_check.audit(v, elf, target, native, prior, result)
    (out / "functions.tsv").write_bytes(baseline)
    need(baseline == (HERE / "functions.tsv").read_bytes(), "linked report drift")
    print("function table", sha256(baseline).hexdigest())

    # Preserve the original link and controls. Only the extra users of
    # the map operations and one dependency's partition change here.
    import owners
    for with_cache in (True, False):
        owners.control(out, v, target, native, with_cache)
    extended = owners.build(out, v, True, True)
    table = link_check.audit(v, extended, target, native, prior, result, expanded=True)
    owners.compare(baseline, table)
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="fresh private build directory")
    ns = parser.parse_args()
    need(not sys.flags.optimize and os.getenv("CARGO_NET_OFFLINE") == "true",
         "use unoptimized Python and offline Cargo")
    manifest()
    out = ns.output.resolve()
    out.mkdir(parents=True)
    results = compare(out, *compiler.compile_probe(out, controls=True))
    (out / "owners.tsv").write_bytes(results)
    need(results == (HERE / "owners.tsv").read_bytes(), "owner report drift")
    print("owner table", sha256(results).hexdigest())


if __name__ == "__main__":
    main()
