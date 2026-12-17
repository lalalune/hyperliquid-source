#!/usr/bin/env python3
"""Mutation controls for the account undo arms of `src/node115-sstore-journaled`.

Copies the crate under work/ (ignored), applies one binary-derived rule
change at a time to lib.rs and requires `cargo test` to fail; the unchanged
copy must pass. Then, for each code-byte control of this packet's
`emulate.py`, regenerates the account-undo vectors from the patched #115 code and
requires the unchanged crate to fail on them (or the generator's own checks
to reject the patched code). The same patched vectors are replayed through
the static-reading model of node115-transient-rollback-branches
(crosscheck/), which must pass the committed vectors; whether each control
fails it is recorded. Writes the failing tests to mutations.json. The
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
WORK = ROOT / "work/re11-node115-undo-account-mutations"

# (label, [(exact text occurring once in lib.rs, replacement)])
MUTATIONS = [
    ("tag 0 sets 0x20 (0x5be344c)",
     [("Entry::AccountWarmed { address } => first(accounts, address)?.status |= 0x10,",
       "Entry::AccountWarmed { address } => first(accounts, address)?.status |= 0x20,")]),
    ("tag 1 mode 0 keeps bit 0x02 (0x5be397e)",
     [("                0 => account.status &= 0xbd,", "                0 => account.status &= 0xbf,")]),
    ("tag 1 mode 2 masked like mode 1 (0x5be36b2)",
     [("                1 => account.status &= 0xbf,\n                _ => {}",
       "                _ => account.status &= 0xbf,")]),
    ("tag 1 debits the target for one address (0x5be39be)",
     [("            if target != address {", "            if true {")]),
    ("tag 4 skips the second lookup for one address",
     [("            let to = accounts.get_mut(to).ok_or(RevertFault::MissingTarget)?;",
       "            if to == from {\n                return Ok(());\n            }\n"
       "            let to = accounts.get_mut(to).ok_or(RevertFault::MissingTarget)?;")]),
    ("tag 4 missing to reported as the first lookup (0x5be3529)",
     [("            let to = accounts.get_mut(to).ok_or(RevertFault::MissingTarget)?;",
       "            let to = accounts.get_mut(to).ok_or(RevertFault::MissingAccount)?;")]),
    ("balance chains drop the carry between limbs",
     [("        carry = c1 || c2;", "        carry = c1 && c2;")]),
    ("tag 3 limbs reversed (0x5be3602..0x5be3613)",
     [("        } => first(accounts, address)?.balance = *old_balance,",
       "        } => {\n            let mut w = *old_balance;\n            w.reverse();\n"
       "            first(accounts, address)?.balance = w;\n        }")]),
    ("tag 5 previous nonce + 1 (0x5be36e8)",
     [("        } => first(accounts, address)?.nonce = *previous_nonce,",
       "        } => first(accounts, address)?.nonce = previous_nonce.wrapping_add(1),")]),
    ("tag 6 wraps below zero (0x5be371a)",
     [("account.nonce = account.nonce.saturating_sub(1);", "account.nonce = account.nonce.wrapping_sub(1);")]),
    ("tag 7 ignores the flag byte (0x5be3646)",
     [("account.status &= !(0x80 | u8::from(*globally));", "account.status &= !0x80;")]),
    ("tag 7 keeps the nonce (0x5be3651)",
     [("            account.nonce = 0;\n", "")]),
    ("tag 11 keeps the code hash (0x5be3485/0x5be3491)",
     [("            account.code_hash = KECCAK_EMPTY;\n", "")]),
    ("tag 11 keeps the code reference (0x5be34b2)",
     [("            account.code = None;\n", "")]),
]
TESTS = 18


def run_tests(cargo, crate, target):
    command = cargo + ["test", "--offline", "--locked", "--no-fail-fast", "--manifest-path", str(crate / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", process.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", process.stdout, re.M)))
    return process.returncode, passed, failed, process.stderr


def crosscheck(cargo, text):
    """Replay `text` through the static-reading model of
    node115-transient-rollback-branches (crosscheck/); True when it fails."""
    vectors = WORK / "crosscheck-vectors.txt"
    vectors.write_text(text)
    command = cargo + ["test", "--offline", "--locked", "--manifest-path", str(HERE / "crosscheck/Cargo.toml")]
    env = {**os.environ, "CARGO_TARGET_DIR": str(WORK / "crosscheck-target"), "RE11_UNDO_VECTORS": str(vectors)}
    return subprocess.run(command, capture_output=True, text=True, env=env).returncode != 0


def target_code_controls(cargo, copy):
    """Each code-byte patch of emulate.CONTROLS must make the regenerated
    vectors fail the unchanged crate, or fail the generator's own checks."""
    spec = importlib.util.spec_from_file_location("re11_undo_accounts_emulate", HERE / "emulate.py")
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
        yield control[0], {"changed_vectors": changed, "failing_tests": failed,
                           "crosscheck_fails": crosscheck(cargo, texts[emulate.FILE])}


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
    if crosscheck(cargo, (copy / "tests" / "emulated-undo-accounts.txt").read_text()):
        raise SystemExit("the cross-check must pass on the committed vectors")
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
