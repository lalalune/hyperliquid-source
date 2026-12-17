#!/usr/bin/env python3
"""RE-010 #3919: source mutants of src/exchange/src/validator_register.rs against the replay.

Applies one mutation at a time (the review's M1-M5 plus two more adjacent swaps), runs the
validator_register test binary, prints whether it is killed, and restores the file. Every mutant
must be killed. Run from the repository root:

    python3 research/work-items/RE-010-node115-validator-register-self-delegation/mutants.py
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "src/exchange/src/validator_register.rs"
ALLOW = """    if !request.permissionless && !allowlist.contains(&request.user) {
        return RegisterOutcome::Rejected(TAG_INVALID_VALIDATOR);
    }
"""
CHAIN = """    if request.chain == StakingChain::Local {
        return RegisterOutcome::Rejected(TAG_ACTION_DISABLED_ON_CHAIN);
    }
"""
BOUND = """    let wei = request.initial_wei;
    if wei >= INITIAL_WEI_BOUND {
        return RegisterOutcome::InvalidAmount(wei);
    }
"""
DISABLE = """        if request.disable_delegations {
            return RegisterOutcome::Rejected(TAG_DELEGATIONS_DISABLED);
        }
"""
NATIVE = """        if request.native_token_tag as u8 == 0 {
            return RegisterOutcome::Rejected(TAG_NATIVE_TOKEN_MISSING);
        }
"""
BELOW = """        if wei < request.self_delegation_requirement {
            return RegisterOutcome::Rejected(TAG_SELF_DELEGATION_INSUFFICIENT);
        }
"""
BALANCE = """        if staking.available_balance(&request.user) < wei {
            return RegisterOutcome::Rejected(TAG_INSUFFICIENT_BALANCE_DELEGATE);
        }
"""
MUTANTS = (
    ("M1 native low byte != 1", "request.native_token_tag as u8 == 0", "request.native_token_tag as u8 != 1"),
    ("M2 swap 0x10c and 0x10a", DISABLE + NATIVE, NATIVE + DISABLE),
    ("M3 swap 0x98 and 0x92", ALLOW + CHAIN, CHAIN + ALLOW),
    ("M4 0x154 before 0x92", CHAIN + BOUND, BOUND + CHAIN),
    ("M5 native 32 bits == 0", "request.native_token_tag as u8 == 0", "request.native_token_tag == 0"),
    ("M6 swap 0x10a and 0x145", NATIVE + BELOW, BELOW + NATIVE),
    ("M7 swap 0x145 and 0x10b", BELOW + BALANCE, BALANCE + BELOW),
)


def run_tests():
    proc = subprocess.run(
        ["cargo", "test", "--locked", "--offline", "--manifest-path", "src/exchange/Cargo.toml",
         "--test", "validator_register"], capture_output=True, text=True, cwd=ROOT)
    lines = (proc.stdout + proc.stderr).splitlines()
    keep = [line.split("; finished in")[0] for line in lines
            if line.startswith("test result") or line.endswith("FAILED") or line.startswith("error")]
    return proc.returncode, keep


def main():
    original = SRC.read_text()
    status = 0
    try:
        rc, keep = run_tests()
        print("baseline rc=%d" % rc)
        for line in keep:
            print("  " + line)
        if rc != 0:
            status = 1
        for name, old, new in MUTANTS:
            if original.count(old) != 1:
                print("%s: pattern occurs %d times" % (name, original.count(old)))
                status = 1
                continue
            SRC.write_text(original.replace(old, new))
            rc, keep = run_tests()
            print("%s rc=%d %s" % (name, rc, "killed" if rc != 0 else "SURVIVED"))
            for line in keep:
                print("  " + line)
            if rc == 0:
                status = 1
    finally:
        SRC.write_text(original)
    return status


if __name__ == "__main__":
    sys.exit(main())
