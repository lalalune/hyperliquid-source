#!/usr/bin/env python3
"""Mutation controls for the code-read model of `src/node115-sstore-journaled`.

Copies the crate and this packet's crosscheck crate under work/ (ignored),
applies one binary-derived rule change at a time to lib.rs and requires the
crosscheck's `cargo test` to fail; the unchanged copy must pass. Then, for
each code-byte control of `emulate.py`, regenerates the vectors from the
patched #115 code and requires the unchanged crate to fail on them (or the
generator's own checks to reject the patched code). Writes the failing tests
to mutations.json. The node binary is never executed; its bytes are
interpreted by tools/x86_115.py.

    python3 mutation_controls.py [--cargo "cargo +1.95.0"] [--check]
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
CROSSCHECK = HERE / "crosscheck"
WORK = ROOT / "work/re11-node115-code-read-mutations"

# (label, [(exact text occurring once in lib.rs, replacement)])
FOLD = "        Read::Found(code) => code,\n        Read::Absent | Read::Failed => default(),\n"
MUTATIONS = [
    ("adapter: found code is replaced by the default (0x43c8eff)",
     [(FOLD, "        Read::Found(_) | Read::Absent | Read::Failed => default(),\n")]),
    ("adapter: absent code is a fresh empty code, not the default static (0x43c8f01)",
     [(FOLD, "        Read::Found(code) => code,\n        Read::Absent => Arc::new(Vec::new()),\n"
             "        Read::Failed => default(),\n")]),
    ("adapter: an error is a fresh empty code, not the default static (0x43c8f27)",
     [(FOLD, "        Read::Found(code) => code,\n        Read::Absent => default(),\n"
             "        Read::Failed => Arc::new(Vec::new()),\n")]),
    ("prep: the empty hash is read like any other (0x433c617 / 0x433c747)",
     [("    account.code = Some(if account.code_hash == KECCAK_EMPTY {\n",
       "    account.code = Some(if account.code_hash != account.code_hash {\n")]),
    ("prep: present code is replaced (0x433c5d7 / 0x433c707)",
     [("    if account.code.is_some() {\n        return;\n    }\n    account.code = Some(", "    account.code = Some(")]),
    # review finding (bytes): each half of the keccak256("") compare must be observed (pand at 0x433c60f / 0x433c73f)
    ("prep: only hash bytes 16..32 are compared with keccak256(\"\") (0x433c5ff / 0x433c72f)",
     [("    account.code = Some(if account.code_hash == KECCAK_EMPTY {\n",
       "    account.code = Some(if account.code_hash[16..] == KECCAK_EMPTY[16..] {\n")]),
    ("prep: only hash bytes 0..16 are compared with keccak256(\"\") (0x433c607 / 0x433c737)",
     [("    account.code = Some(if account.code_hash == KECCAK_EMPTY {\n",
       "    account.code = Some(if account.code_hash[..16] == KECCAK_EMPTY[..16] {\n")]),
    # review finding (evidence): the key, the order of the two prep tests and found-object counts must be observed
    ("adapter: the read is keyed by keccak256(\"\"), not the code hash (rdx at 0x43c8ee0 / 0x433c642)",
     [("    match reader.read_code(code_hash) {\n", "    match reader.read_code(&KECCAK_EMPTY) {\n")]),
    ("prep: the empty hash is tested before present code (0x433c5d7 precedes 0x433c617)",
     [("    if account.code.is_some() {\n        return;\n    }\n    account.code = Some(if account.code_hash == KECCAK_EMPTY {\n",
       "    if account.code_hash == KECCAK_EMPTY {\n        account.code = Some(default());\n        return;\n    }\n"
       "    if account.code.is_some() {\n        return;\n    }\n    account.code = Some(if account.code_hash == KECCAK_EMPTY {\n")]),
    ("adapter: found code gains a reference (returned without a count change, 0x43c8eff)",
     [(FOLD, "        Read::Found(code) => {\n            std::mem::forget(Arc::clone(&code));\n            code\n        }\n"
             "        Read::Absent | Read::Failed => default(),\n")]),
]
TESTS = 2


def run_tests(cargo, crate, target):
    command = cargo + ["test", "--offline", "--locked", "--no-fail-fast", "--manifest-path", str(crate / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", process.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", process.stdout, re.M)))
    return process.returncode, passed, failed, process.stderr


def target_code_controls(cargo, check):
    """Each code-byte patch of emulate.CONTROLS must make the regenerated vectors fail the unchanged crate,
    or fail the generator's own checks."""
    spec = importlib.util.spec_from_file_location("re11_code_read_tags_emulate", HERE / "emulate.py")
    emulate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(emulate)
    image = emulate.X.load_image()
    name = emulate.FILE
    original = (check / "tests" / name).read_text()
    for control in emulate.CONTROLS:
        texts, rejected_by = emulate.build_control(image, control)
        if rejected_by:
            yield control[0], {"generator_rejected": rejected_by}
            continue
        changed = sorted(n for n in texts if texts[n] != original)
        (check / "tests" / name).write_text(texts[name])
        code, _, failed, stderr = run_tests(cargo, check, WORK / "target")
        (check / "tests" / name).write_text(original)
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
    if WORK.exists():
        shutil.rmtree(WORK)
    crate, check = WORK / "crate", WORK / "crosscheck"
    crate.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "lib.rs"):
        shutil.copy(CRATE / name, crate / name)
    check.mkdir()
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(CROSSCHECK / name, check / name)
    shutil.copytree(CROSSCHECK / "tests", check / "tests")
    manifest = (check / "Cargo.toml").read_text()
    anchor = 'path = "../../../../src/node115-sstore-journaled"'
    if manifest.count(anchor) != 1:
        raise SystemExit("crosscheck dependency anchor")
    (check / "Cargo.toml").write_text(manifest.replace(anchor, 'path = "%s"' % crate))
    code, passed, failed, _ = run_tests(cargo, check, WORK / "target")
    if code != 0 or failed or len(passed) != TESTS:
        raise SystemExit(f"unmutated crate must pass all {TESTS} crosscheck tests (exit {code}, failed {failed})")
    results = []
    for label, edits in MUTATIONS:
        text = source
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f"mutation anchor not unique: {label}")
            text = text.replace(old, new)
        (crate / "lib.rs").write_text(text)
        code, _, failed, stderr = run_tests(cargo, check, WORK / "target")
        if code == 0 or not failed:
            raise SystemExit(f"mutation survived: {label}\n{stderr[-2000:]}")
        results.append({"mutation": label, "failing_tests": failed})
    (crate / "lib.rs").write_text(source)
    target_controls = [{"control": control, **outcome} for control, outcome in target_code_controls(cargo, check)]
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
