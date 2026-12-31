#!/usr/bin/env python3
"""Mutants of src/vaults/src/ledger_events.rs: each one must make `tests/ledger_events_115.rs` fail.

The crate is copied into a new directory (path dependencies and the records.json path rewritten to absolute
repository paths), so the repository is never modified. The unmutated copy must pass first.
Usage: python3 rust_mutants.py --outdir work/<new-dir>
"""
import argparse
import json
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src" / "vaults"
MOD = "src/ledger_events.rs"
TEST = "tests/ledger_events_115.rs"

# (label, file, original text, mutated text); each original must occur exactly once.
MUTANTS = [
    ("hash: a and b swapped", MOD, "event_context(mode, word_28, word_08, 0)", "event_context(mode, word_08, word_28, 0)"),
    ("hash: any non-zero state dword hashes", MOD, "if state_tag == 1 {", "if state_tag != 0 {"),
    ("hash: low state bit gates (review finding 2)", MOD, "if state_tag == 1 {", "if state_tag & 1 == 1 {"),
    ("hash: mode ignored (review finding 2)", MOD, "event_context(mode, word_28, word_08, 0)",
     "event_context(0, word_28, word_08, 0)"),
    ("vaultDeposit vault at +0x18", MOD, "buf[0x10..0x24].copy_from_slice(&d.vault);", "buf[0x18..0x2c].copy_from_slice(&d.vault);"),
    ("vaultWithdraw user at +0x45", MOD, "buf[0x44..0x58].copy_from_slice(&w.user);", "buf[0x45..0x59].copy_from_slice(&w.user);"),
    ("vaultWithdraw commission and closingCost swapped", MOD, "put_f64(buf, 0x10, w.commission);", "put_f64(buf, 0x10, w.closing_cost);"),
    ("vaultLeaderCommission tag 2^63+6", MOD, "NICHE + 7;", "NICHE + 6;"),
    ("leader option read at +0xb0", MOD, "LEADER_OPTION_AT: usize = 0xb8;", "LEADER_OPTION_AT: usize = 0xb0;"),
    ("deposit users [vault, depositor]", MOD, "users: vec![depositor, vault_key],\n            delta: *result,",
     "users: vec![vault_key, depositor],\n            delta: *result,"),
    ("byte level: withdrawal recorded before the leader event", MOD, "    calls.push(SinkCall {\n        site: SITE_SHARED,",
     "    calls.insert(0, SinkCall {\n        site: SITE_SHARED,"),
    ("typed: withdrawal before the leader event", MOD, "    events.push(LedgerEvent {\n        users: vec![r.depositor, r.vault],",
     "    events.insert(0, LedgerEvent {\n        users: vec![r.depositor, r.vault],"),
    ("row: hash at +0xc0", MOD, "out[0xc8..0xe8].copy_from_slice(&self.hash);", "out[0xc0..0xe0].copy_from_slice(&self.hash);"),
    ("row: capacity written as 0", MOD, "out[0x00..0x08].copy_from_slice(&n.to_le_bytes());", "out[0x00..0x08].copy_from_slice(&0u64.to_le_bytes());"),
    ("sink: clock read before the recorder check", MOD,
     "        let Some(store) = self.recorder.as_mut() else {\n            return RecordOutcome::Discarded;\n        };\n        let now = clock();",
     "        let now = clock();\n        let Some(store) = self.recorder.as_mut() else {\n            return RecordOutcome::Discarded;\n        };"),
    ("timed mode with zero length kept", MOD, "if self.timed_length == 0 =>", "if self.timed_length == 7 =>"),
    ("dispatch: non-negative word is index 0", MOD, "        } else {\n            1\n        }", "        } else {\n            0\n        }"),
    # vault creation (RE-010-node115-vault-create-ledger-event)
    ("vaultCreate fee ignores the flag (constant 0.0)", MOD, "fee: if flag == 0 { VAULT_CREATE_FEE } else { 0.0 },",
     "fee: 0.0,"),
    ("vaultCreate fee on a non-zero flag", MOD, "fee: if flag == 0 { VAULT_CREATE_FEE } else { 0.0 },",
     "fee: if flag != 0 { VAULT_CREATE_FEE } else { 0.0 },"),
    ("vaultCreate fee from the flag's low bit (review finding: flag 2)", MOD,
     "fee: if flag == 0 { VAULT_CREATE_FEE } else { 0.0 },", "fee: if flag & 1 == 0 { VAULT_CREATE_FEE } else { 0.0 },"),
    ("vaultCreate fee ignores the flag's top bit (flag 0x80)", MOD,
     "fee: if flag == 0 { VAULT_CREATE_FEE } else { 0.0 },", "fee: if flag & 0x7f == 0 { VAULT_CREATE_FEE } else { 0.0 },"),
    ("vaultCreate usdc from a signed conversion", MOD, "usdc: amount as f64 / 1e6,", "usdc: amount as i64 as f64 / 1e6,"),
    ("vaultCreate vault at +0x10", MOD, "buf[0x18..0x2c].copy_from_slice(&c.vault);",
     "buf[0x10..0x24].copy_from_slice(&c.vault);"),
    ("vaultCreate tag 2^63+4", MOD, "pub const VAULT_CREATE_TAG: u64 = NICHE + 3;", "pub const VAULT_CREATE_TAG: u64 = NICHE + 4;"),
    ("typed create users [vault, creator]", MOD,
     "users: vec![creator, vault],\n            delta: LedgerDelta::VaultCreate",
     "users: vec![vault, creator],\n            delta: LedgerDelta::VaultCreate"),
    ("byte-level create users [vault, creator]", MOD, "users: vec![creator, vault],\n            delta,\n",
     "users: vec![vault, creator],\n            delta,\n"),
    ("create records on a rejected move", MOD, "        MoveOutcome::Accepted { .. } => vec![LedgerEvent {",
     "        _ => vec![LedgerEvent {"),
]


def cargo(copy, target):
    run = subprocess.run(["cargo", "test", "--offline", "--manifest-path", str(copy / "Cargo.toml"), "--target-dir",
                          str(target), "--test", "ledger_events_115"], capture_output=True, text=True)
    log = run.stdout + run.stderr
    failed = sorted(line.split()[1] for line in log.splitlines() if line.startswith("test ") and line.endswith("FAILED"))
    return run.returncode, "error[E" in log or "could not compile" in log, failed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--outdir", required=True)
    out = Path(parser.parse_args().outdir).resolve()
    if out.exists():
        raise SystemExit("refusing an existing path: %s" % out)
    copy = out / "vaults"
    shutil.copytree(CRATE, copy, ignore=shutil.ignore_patterns("target"))
    toml = copy / "Cargo.toml"
    toml.write_text(toml.read_text().replace('path = "../', 'path = "%s/' % (ROOT / "src")))
    test = copy / TEST
    test.write_text(test.read_text().replace('"../../../research/', '"%s/research/' % ROOT))
    code, broken, failed = cargo(copy, out / "target")
    if code != 0:
        raise SystemExit("baseline copy does not pass: %r" % failed)
    rows = []
    for label, rel, old, new in MUTANTS:
        path = copy / rel
        text = path.read_text()
        if text.count(old) != 1:
            raise SystemExit("mutant site not unique: " + label)
        path.write_text(text.replace(old, new))
        code, broken, failed = cargo(copy, out / "target")
        path.write_text(text)
        rows.append({"mutant": label, "caught": code != 0 and not broken and bool(failed), "failed_tests": failed})
        print("%-60s %s %s" % (label, "caught" if rows[-1]["caught"] else "SURVIVED", ",".join(failed)))
    (out / "mutants.json").write_text(json.dumps(rows, indent=1, sort_keys=True) + "\n")
    caught = sum(r["caught"] for r in rows)
    print("%d/%d mutants caught" % (caught, len(rows)))
    if caught != len(rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
