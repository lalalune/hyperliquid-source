#!/usr/bin/env python3
"""Corruption controls for the executed-byte oracle test.

Each mutant flips one native decision of 0x2c02dd0 in src/bridge/src/finalized_withdrawal.rs: the 13
mutants of finalized-withdrawal-ledger-event/rust_mutants.py, then two that change the order of the word and
flag tests. Only the oracle test
src/bridge/tests/finalized_withdrawal_emulated.rs is run, so every kill comes from the interpreted target
rows. The source file is restored afterwards. Run from the repository root.
"""
import subprocess
import sys
from pathlib import Path

SRC = Path("src/bridge/src/finalized_withdrawal.rs")
MUTANTS = [
    ("gate jae to ja (0x2c02df7)", "if amount >= AMOUNT_LIMIT {", "if amount > AMOUNT_LIMIT {"),
    ("gate removed (0x2c02df7)", "if amount >= AMOUNT_LIMIT {", "if false {"),
    ("errors not forwarded (0x2c02e62)",
     "if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {", "if false {"),
    ("low byte of the word only (0x2c02e5c)",
     "if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {", "if result[0] != 0xa2 {"),
    ("any nonzero flag decides (0x2c02e68)", "if result[2] != 1 {", "if result[2] == 0 {"),
    ("fee of the last perp DEX (0x2c02e97)", ".first()", ".last()"),
    ("missing perp DEX tolerated (0x2c02e78)", ".ok_or(InvalidPerpDex)", ".or(Some(0)).ok_or(InvalidPerpDex)"),
    ("Debug not Display (0x46ef6d0)", "fmt::Display::fmt(self, f)", "f.write_str(\"InvalidPerpDex\")"),
    ("signed fee conversion (0x2c02eb9)", "fee: fee as f64 / USD_SCALE,", "fee: fee as i64 as f64 / USD_SCALE,"),
    ("reciprocal scaling (0x2c02e8a)", "usdc: amount as f64 / USD_SCALE,",
     "usdc: amount as f64 * (1.0 / USD_SCALE),"),
    ("nonce from +0x28 (0x2c02e7e)", "nonce: u64::from_le_bytes(input[32..40]",
     "nonce: u64::from_le_bytes(input[40..48]"),
    ("user from destination (0x2c02f33)", "try_from(&input[48..68])", "try_from(&input[68..88])"),
    ("hash from the input (0x2c02f86)", "let hash: [u8; 32] = result[3..35]", "let hash: [u8; 32] = input[..32]"),
    # Review findings: the word test (0x2c02e5c) precedes the flag test (0x2c02e68). Both mutants agree with
    # the native code whenever byte 2 is 1, so only rows pairing an error word with another flag kill them.
    ("flag test before word test (0x2c02e5c/0x2c02e68)",
     "    if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {\n"
     "        return Err(WithdrawalEntryError::Forwarded(result));\n"
     "    }\n"
     "    if result[2] != 1 {\n"
     "        return Ok(());\n"
     "    }\n",
     "    if result[2] != 1 {\n"
     "        return Ok(());\n"
     "    }\n"
     "    if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {\n"
     "        return Err(WithdrawalEntryError::Forwarded(result));\n"
     "    }\n"),
    ("errors forwarded only with flag 1 (0x2c02e62)",
     "if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {",
     "if result[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() && result[2] == 1 {"),
]


def main():
    original = SRC.read_text()
    survived = 0
    try:
        for name, old, new in MUTANTS:
            if original.count(old) != 1:
                sys.exit(f"mutant site not unique: {name}")
            SRC.write_text(original.replace(old, new))
            run = subprocess.run(
                ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/bridge/Cargo.toml",
                 "--test", "finalized_withdrawal_emulated"],
                capture_output=True, text=True)
            failing = [l.split()[1] for l in run.stdout.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
            killed = run.returncode != 0 and bool(failing)
            survived += not killed
            print(f"mutant {name}: {'killed by ' + ', '.join(failing) if killed else 'SURVIVED'}")
    finally:
        SRC.write_text(original)
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} mutants killed")
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
