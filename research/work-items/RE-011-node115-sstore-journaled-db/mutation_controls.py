#!/usr/bin/env python3
"""Mutation controls for `src/node115-sstore-journaled`.

Copies the crate under work/ (ignored), applies one binary-derived rule
change at a time and requires `cargo test` to fail; the unchanged copy must
pass. Writes the per-mutation failing tests to mutations.json in this packet.
Only the Rust reconstruction runs; the node binary is not executed.
Usage: python3 mutation_controls.py [--cargo "cargo +1.95.0"] [--check]
"""
import argparse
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
]


def run_tests(cargo, crate, target):
    command = cargo + ["test", "--offline", "--locked", "--no-fail-fast", "--manifest-path", str(crate / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env={**__import__("os").environ, "CARGO_TARGET_DIR": str(target)})
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", process.stdout, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", process.stdout, re.M)))
    return process.returncode, passed, failed, process.stderr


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
    if code != 0 or failed or len(passed) != 8:
        raise SystemExit(f"unmutated crate must pass all 8 tests (exit {code}, failed {failed})")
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
    version = subprocess.run(cargo[:1] + cargo[1:2] + ["--version"], capture_output=True, text=True).stdout.strip()
    report = {"cargo": version, "unmutated_tests_passed": len(passed), "mutations": results}
    out = HERE / "mutations.json"
    text = json.dumps(report, indent=1) + "\n"
    if args.check:
        if out.read_text() != text:
            raise SystemExit("mutations.json differs from this run")
    else:
        out.write_text(text)
    print(f"{len(results)}/{len(MUTATIONS)} mutations rejected; unmutated crate passed {len(passed)} tests")


if __name__ == "__main__":
    sys.exit(main())
