#!/usr/bin/env python3
"""Mutation controls for the static-gas dispatch part of `src/node115-sstore-journaled`.

Copies the crate under work/ (ignored), applies one binary-derived rule
change at a time to lib.rs and requires `cargo test` to fail; the unchanged
copy must pass. Then, for each code-byte control of this packet's
`emulate.py`, regenerates the dispatch vectors from the patched #115 code and
requires the unchanged crate to fail on them (or the generator's own checks
to reject the patched code). Writes the failing tests to mutations.json. The
node binary is never executed; its bytes are interpreted by tools/x86_115.py.
Usage: python3 mutation_controls.py [--cargo "cargo +1.95.0"] [--check]
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-sstore-journaled"
WORK = ROOT / "work/re11-node115-dispatch-mutations"

# (label, [(exact text occurring once in lib.rs, replacement)])
MUTATIONS = [
    ("SLOAD price at spec 6 800 -> 801 (0x2962f33)",
     [("0x54 => [50, 200, 800, 100][set],", "0x54 => [50, 200, 801, 100][set],")]),
    ("spec 7 priced like spec 6 (cutoff 0x2962f26)",
     [("        6 => 2,\n", "        6 | 7 => 2,\n")]),
    ("spec 2 priced like spec 0..=1 (cutoff 0x2962f18)",
     [("        0 | 1 => 0,\n        2..=5 => 1,\n", "        0..=2 => 0,\n        3..=5 => 1,\n")]),
    ("SSTORE static price 0 -> 100 (0x601af2 run)",
     [("    2, 3, 3, 3, 100, 0, 8, 10,", "    2, 3, 3, 3, 100, 100, 8, 10,")]),
    ("CALL family price below spec 2 40 -> 700",
     [("0xf1 | 0xf2 | 0xf4 | 0xfa => [40, 700, 700, 100][set],",
       "0xf1 | 0xf2 | 0xf4 | 0xfa => [700, 700, 700, 100][set],")]),
    ("SELFDESTRUCT price below spec 2 0 -> 5000",
     [("0xff => [0, 5000, 5000, 5000][set],", "0xff => [5000, 5000, 5000, 5000][set],")]),
    ("LOG4 price 375 -> 0",
     [("    375, 375, 375, 375, 375, 0,", "    375, 375, 375, 375, 0, 0,")]),
    ("charge test inclusive (jb -> jbe at 0x22d90fa/0x29a33b7)",
     [("let Some(rest) = i.gas_remaining.checked_sub(price) else {",
       "let Some(rest) = i.gas_remaining.checked_sub(price).filter(|&rest| rest != 0) else {")]),
    ("static borrow saturates instead of halting",
     [("let Some(rest) = i.gas_remaining.checked_sub(price) else {",
       "let Some(rest) = i.gas_remaining.checked_sub(price).or(Some(0)) else {")]),
    ("halt keeps the gas on out of gas (0x432cda5)",
     [("    if status == OUT_OF_GAS {\n        i.gas_remaining = 0;\n    }\n", "")]),
    ("halt zeroes the gas for every status",
     [("    if status == OUT_OF_GAS {\n        i.gas_remaining = 0;", "    if status != 0 {\n        i.gas_remaining = 0;")]),
    ("timeout flag tested before the counter increment (0x22d90b8)",
     [("        timer.counter = timer.counter.wrapping_add(1);\n        if timer.expired {\n"
       "            return halt(i, OUT_OF_GAS);\n        }\n",
       "        if timer.expired {\n            return halt(i, OUT_OF_GAS);\n        }\n"
       "        timer.counter = timer.counter.wrapping_add(1);\n")]),
    ("timeout halts with 0x21 instead of 0x20 (0x22d9265)",
     [("        if timer.expired {\n            return halt(i, OUT_OF_GAS);",
       "        if timer.expired {\n            return halt(i, 0x21);")]),
]
TESTS = 17


def run_tests(cargo, crate, target):
    command = cargo + ["test", "--offline", "--locked", "--no-fail-fast", "--manifest-path", str(crate / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", process.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", process.stdout, re.M)))
    return process.returncode, passed, failed, process.stderr


def target_code_controls(cargo, copy):
    """Each code-byte patch of emulate.CONTROLS must make the regenerated
    vectors fail the unchanged crate, or fail the generator's own checks."""
    spec = importlib.util.spec_from_file_location("re11_dispatch_emulate", HERE / "emulate.py")
    emulate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(emulate)
    image = emulate.X.load_image()
    originals = {name: (copy / "tests" / name).read_text() for name in emulate.FILES}
    for control in emulate.CONTROLS:
        texts, rejected_by = emulate.build_control(image, control)
        if rejected_by:
            yield control[0], {"generator_rejected": rejected_by}
            continue
        changed = sorted(name for name in texts if texts[name] != originals[name])
        for name, text in texts.items():
            (copy / "tests" / name).write_text(text)
        code, _, failed, stderr = run_tests(cargo, copy, WORK / "target")
        for name, text in originals.items():
            (copy / "tests" / name).write_text(text)
        if code == 0 or not failed:
            raise SystemExit(f"target-code control survived: {control[0]}\n{stderr[-2000:]}")
        yield control[0], {"changed_vectors": changed, "failing_tests": failed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo +1.95.0")
    parser.add_argument("--check", action="store_true", help="require mutations.json to equal this run")
    args = parser.parse_args()
    cargo = args.cargo.split()
    source = (CRATE / "lib.rs").read_text()
    copy = WORK / "crate"
    if copy.exists():
        shutil.rmtree(copy)
    copy.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "lib.rs"):
        shutil.copy(CRATE / name, copy / name)
    shutil.copytree(CRATE / "tests", copy / "tests")
    code, passed, failed, _ = run_tests(cargo, copy, WORK / "target")
    if code != 0 or failed or len(passed) != TESTS:
        raise SystemExit(f"unmutated crate must pass all {TESTS} tests (exit {code}, failed {failed})")
    results = []
    for label, edits in MUTATIONS:
        text = source
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f"mutation anchor not unique: {label}")
            text = text.replace(old, new)
        (copy / "lib.rs").write_text(text)
        code, _, failed, stderr = run_tests(cargo, copy, WORK / "target")
        if code == 0 or not failed:
            raise SystemExit(f"mutation survived: {label}\n{stderr[-2000:]}")
        results.append({"mutation": label, "failing_tests": failed})
    (copy / "lib.rs").write_text(source)
    target_controls = [{"control": control, **outcome} for control, outcome in target_code_controls(cargo, copy)]
    version = subprocess.run(cargo + ["--version"], capture_output=True, text=True).stdout.strip()
    report = {"cargo": version, "unmutated_tests_passed": len(passed), "mutations": results,
              "target_code_controls": target_controls}
    out = HERE / "mutations.json"
    text = json.dumps(report, indent=1) + "\n"
    if args.check:
        if out.read_text() != text:
            raise SystemExit("mutations.json differs from this run")
    else:
        out.write_text(text)
    print(f"{len(results)}/{len(MUTATIONS)} mutations rejected; {len(target_controls)} target-code controls rejected; "
          f"unmutated crate passed {len(passed)} tests")


if __name__ == "__main__":
    sys.exit(main())
