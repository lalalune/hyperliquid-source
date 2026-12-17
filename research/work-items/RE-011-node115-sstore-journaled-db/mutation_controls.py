#!/usr/bin/env python3
"""Mutation controls for `src/node115-sstore-journaled`.

Copies the crate under work/ (ignored), applies one binary-derived rule
change at a time and requires `cargo test` to fail; the unchanged copy must
pass. Then, for each code-byte control of `emulate.py`, regenerates the
emulated vectors from the patched #115 code and requires the unchanged Rust
crate to fail on them; a control the generator's own checks reject fails this
script, because it would not reach the crate. Writes the failing tests to
mutations.json in this packet. The node binary is never executed; its bytes
are interpreted by tools/x86_115.py.
Usage: python3 mutation_controls.py [--cargo "cargo +1.95.0"] [--check]
"""
import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-sstore-journaled"
WORK = ROOT / "work/re11-node115-sstore-journaled-mutations"

# (label, [(exact text occurring once in lib.rs, replacement)])
MUTATIONS = [
    ("loader: no original refresh on a slow-path hit (0x4e33680/0x433bcf0)",
     [("            slot.original = slot.present;\n", "")]),
    ("loader: created account reads the database (0x4e33c52)",
     [("let value = if created {", "let value = if false && created {")]),
    ("loader: warm fast path ignores the transaction id",
     [("if slot.transaction_id == transaction_id && slot.cold == 0 {", "if slot.cold == 0 {")]),
    ("loader: resident cold slot ignores skip",
     [("                return Load::Skipped;\n            }\n            // Every slow-path hit",
       "                let _ = ();\n            }\n            // Every slow-path hit")]),
    ("loader: cold load not journaled (tag 9)",
     [("        journal.push(Entry::StorageWarmed { address, key: *key });\n", "")]),
    ("store: touch journaled on every store (tag 2)",
     [("if account.status & 4 == 0 {", "if true {")]),
    ("store: same-value store journaled (tag 8)",
     [("if present != *new {", "if true {")]),
    ("handler: skip gate inclusive (+0xc8)",
     [("let skip = i.spec > 6 && i.gas_remaining < p.cold_gate;", "let skip = i.spec > 6 && i.gas_remaining <= p.cold_gate;")]),
    ("handler: store failure is 0x36 at spec 7",
     [("return Ok(if i.spec > 6 && !kind_bit {", "return Ok(if i.spec > 7 && !kind_bit {")]),
    ("handler: modern pricing from spec 7",
     [("let modern = i.spec >= 6;", "let modern = i.spec >= 7;")]),
    ("handler: cold surcharge dropped (+0xd0)",
     [("let base = if cold { p.cold_surcharge } else { 0 };", "let base = if cold { 0 } else { 0 };")]),
    ("handler: reserve taken for any zero original (+0x150)",
     [("if original == present && original == ZERO {", "if original == ZERO {")]),
    ("state read: storage read for an absent account (0x43c89a0)",
     [("        Read::Found(_) => match reader.read_storage(address, key) {",
       "        Read::Found(_) | Read::Absent => match reader.read_storage(address, key) {"),
      ("        Read::Absent | Read::Failed => ZERO,\n    }\n}\n\n/// `0x43c8f80`",
       "        Read::Failed => ZERO,\n    }\n}\n\n/// `0x43c8f80`")]),
    ("cache: state bit 1 tested (0x5442136)",
     [("if account.state as u8 & 1 == 0 {", "if account.state as u8 & 2 == 0 {")]),
    ("cache: not-existing account not inserted (0x544214a -> 0x5442165)",
     [("        self.accounts.insert(*address, account);\n        value",
       "        if account.state == CacheAccountState::Loaded {\n            self.accounts.insert(*address, account);\n        }\n        value")]),
    ("cache: found account stored with state 2 (0x5be5b3c)",
     [("state: CacheAccountState::Loaded,", "state: CacheAccountState::StorageCleared,")]),
    ("cache: vacant-slot read not cached (0x54422f8)",
     [("            account.storage.insert(*key, value);\n            return value;", "            return value;")]),
    ("revert: flag from spec 2 (0x29711ab)",
     [("revert_entry(&mut host.accounts, entry, spec >= 3)?;", "revert_entry(&mut host.accounts, entry, spec >= 2)?;")]),
    ("revert: oldest entry first (0x29711f9)",
     [("for entry in removed.iter().rev() {", "for entry in removed.iter() {")]),
    ("revert: touch undo exempts every address (0x5be35a7)",
     [("if flag && *address == PRECOMPILE3 {", "if flag {")]),
    ("revert: tag 9 undo leaves the slot warm (0x5be3585)",
     [("slot.cold = 1;", "slot.cold = 0;")]),
    ("cache: not-existing account gets a nonzero balance (0x5be5c20)",
     [("            balance: ZERO,\n            code_hash: KECCAK_EMPTY,", "            balance: [1, 0, 0, 0],\n            code_hash: KECCAK_EMPTY,")]),
    ("basic read: nonce not copied (0x43c90a6)",
     [("        Read::Found(info) => Some(info),", "        Read::Found(info) => Some(AccountInfo { nonce: 0, ..info }),")]),
    ("revert: tag 8 undo restores the original value (0x5be3977)",
     [("            slot.present = *had_value;", "            slot.original = *had_value;")]),
    ("sload: failure is 0x20 before spec 7 (0x299436f)",
     [("    let failed = if modern {\n        Status::OutOfGas\n    } else {\n        Status::StoreFailed\n    };",
       "    let failed = Status::OutOfGas;")]),
    ("sload: spec 6 is modern (0x2994025)",
     [("    let modern = i.spec > 6;\n    let failed", "    let modern = i.spec > 5;\n    let failed")]),
    ("sload: skip gate inclusive (0x29942ac)",
     [("let skip = modern && i.gas_remaining < p.cold_gate;", "let skip = modern && i.gas_remaining <= p.cold_gate;")]),
    ("sload: cold load charged before spec 7 (0x29943b3)",
     [("    if modern && loaded == Load::Cold {", "    if loaded == Load::Cold {")]),
    ("sload: warm load charged (0x2994389)",
     [("    if modern && loaded == Load::Cold {", "    if modern {")]),
    ("sload: skipped load pushes the slot (0x2994304)",
     [("    if loaded == Load::Skipped {\n        return failed;\n    }\n", "")]),
    ("sload: pushes the original value (rax + 0x20)",
     [("map_or(ZERO, |slot| slot.present)", "map_or(ZERO, |slot| slot.original)")]),
    ("sload: absent account inserted and loaded (0x299419f/0x299428b -> 0x299436f, 0x2994072/0x299415e -> 0x2994309)",
     [("let account = accounts.get_mut(&address)?;", "let account = accounts.entry(address).or_default();")]),
]
TESTS = 19


def run_tests(cargo, crate, target):
    command = cargo + ["test", "--offline", "--locked", "--no-fail-fast", "--manifest-path", str(crate / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env={**__import__("os").environ, "CARGO_TARGET_DIR": str(target)})
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", process.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", process.stdout, re.M)))
    return process.returncode, passed, failed, process.stderr


def target_code_controls(cargo, copy):
    """Each code-byte patch of emulate.CONTROLS must be recorded by the
    generator and make the emulated vectors fail the unchanged crate."""
    spec = importlib.util.spec_from_file_location("re11_journaled_emulate", HERE / "emulate.py")
    emulate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(emulate)
    image = emulate.X.load_image()
    originals = {name: (copy / "tests" / name).read_text() for name in emulate.FILES}
    for control in emulate.CONTROLS:
        texts, rejected_by = emulate.build_control(image, control)
        if rejected_by:
            raise SystemExit(f"target-code control rejected by the generator: {control[0]} ({rejected_by})")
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
    parser.add_argument("--check", action="store_true", help="compare with the retained mutations.json")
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
    target_controls = []
    for control, outcome in target_code_controls(cargo, copy):
        target_controls.append({"control": control, **outcome})
    version = subprocess.run(cargo[:1] + cargo[1:2] + ["--version"], capture_output=True, text=True).stdout.strip()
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
