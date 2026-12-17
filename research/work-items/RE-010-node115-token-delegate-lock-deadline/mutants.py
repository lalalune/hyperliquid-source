#!/usr/bin/env python3
"""RE-010 #3919: source mutant of DelegationState::handle_token_delegate against the replay.

MC (from the round-1 review) disables the permanent self-delegation exemption, so an exempt validator
falls through to the 31557600 s deadline. The token_delegate_deadline replay must fail on it; the file is
restored afterwards. Run from the repository root:

    python3 research/work-items/RE-010-node115-token-delegate-lock-deadline/mutants.py
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "src/node115-staking/src/delegation.rs"
MUTANTS = (
    ("MC exemption disabled",
     "if self.permanent_self_delegation_validators.contains(&validator) {",
     "if false && self.permanent_self_delegation_validators.contains(&validator) {"),
)


def run_tests():
    proc = subprocess.run(
        ["cargo", "test", "--locked", "--offline", "--manifest-path", "src/node115-staking/Cargo.toml",
         "--test", "token_delegate_deadline"], capture_output=True, text=True, cwd=ROOT)
    lines = (proc.stdout + proc.stderr).splitlines()
    keep = [line.split("; finished in")[0] for line in lines
            if line.startswith("test result") or line.endswith("FAILED") or line.startswith("error")
            or line.startswith("  left:") or line.startswith(" right:")]
    return proc.returncode, keep


def main():
    original = SRC.read_text()
    status = 0
    try:
        rc, keep = run_tests()
        print("baseline rc=%d" % rc)
        for line in keep:
            print("  " + line)
        status |= rc != 0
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
            status |= rc == 0
    finally:
        SRC.write_text(original)
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
