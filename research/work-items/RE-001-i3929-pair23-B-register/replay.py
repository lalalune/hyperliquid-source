"""Replay the selected #115 evidence verifiers. Never launches the captured ELF."""
import hashlib
from pathlib import Path
import subprocess
import sys

BASE = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as node:
    if hashlib.file_digest(node, "sha256").hexdigest() != SHA:
        raise ValueError("capture differs")
print("RE-001-i3929-pair23-B-register #115", SHA, flush=True)
checks = [(x, ["--verify"] if "-evm-behavior-" in str(x) else [])
          for x in sorted(BASE.glob("RE-*-node115-*-behavior-*/emulate.py"))]
checks += [(x, []) for x in sorted(BASE.glob("RE-001-node115-vaults-behavior-*/verify.py"))]
checks += [(BASE/"RE-011-node115-bridge-request-abi-emulation/verify.py", []),
           (BASE/"RE-010-node115-dispatch-arm-emulation/emulate.py", ["--check"])]
checks += [(BASE/f"RE-004-node115-{x}-115/verify.py", []) for x in (
    "fee-tier-selection", "fee-trial-gate", "volume-maker-lane", "spot-fill-marker",
    "open-order-cap-emulation", "approve-builder-fee-emulation", "referral-rewards-scale-emulation")]
checks += [(BASE/f"RE-015-node115-constants-{x}-identity/verify.py", []) for x in (
    "crate", "cgu-unwind", "cgu-data")]
checks += [(x, ["--self-test"]) for x, _ in checks if '--self-test' in x.read_text() and x.name == 'emulate.py']
print("selected commands", len(checks))
pin = Path(__file__).with_name("verifiers.sha256")
expected = pin.read_text().splitlines()
actual = sorted(set(hashlib.sha256(x.read_bytes()).hexdigest()+"  "+str(x) for x, _ in checks))
if actual != expected:
    raise ValueError("verifier set or hash changed")
failed = 0
for script, flags in checks:
    print("$ python3 -B", script, *flags, flush=True)
    run = subprocess.run([sys.executable, "-B", str(script), *flags], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    # Retain errors, redact any local checkout path.
    print(run.stdout.replace(str(Path.cwd()), ".").replace(str(Path.home()), "~"), end="")
    print("exit", run.returncode, flush=True)
    failed += int(run.returncode != 0)
print("commands", len(checks), "failed", failed, flush=True)
sys.exit(bool(failed))
