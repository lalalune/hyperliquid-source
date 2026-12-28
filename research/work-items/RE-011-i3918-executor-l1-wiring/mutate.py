"""Model mutation controls for the executor wiring. Run from the repository root; restores executor.rs."""
from pathlib import Path
import shutil
import subprocess

SRC = Path("src/evm/src/executor.rs")
keep = SRC.read_bytes()
MUTATIONS = [
    ("actions before deposits", "let mut effects = deposits;\n    effects.extend(actions);",
     "let mut effects = actions;\n    effects.extend(deposits);"),
    ("no CoreWriter user checks", "exchange.core_writer_users()", "None"),
    ("zero context instead of the tx hash", "            &tx.hash,\n", "            &[0; 32],\n"),
    ("no token map", "|a| exchange.deposit_token(a)", "|_| None"),
    ("scan reverted and halted transactions", "ExecutionStatus::from(&receipt.exit)", "ExecutionStatus::Success"),
]
try:
    for name, old, new in MUTATIONS:
        text = keep.decode()
        assert text.count(old) == 1, name
        SRC.write_text(text.replace(old, new), encoding="utf-8")
        r = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
                            "src/evm/Cargo.toml", "--test", "executor_log_scan_115"],
                           capture_output=True, text=True)
        failed = "panicked at" in r.stdout + r.stderr and "test result: FAILED" in r.stdout
        assert r.returncode == 0 or failed, (name, r.stderr[-2000:])
        line = next((l for l in (r.stdout + r.stderr).splitlines() if "assertion" in l or "left:" in l), "")
        print(f"{name}: {'detected' if failed else 'NOT detected'} {line.strip()[:100]}")
finally:
    SRC.write_bytes(keep)
