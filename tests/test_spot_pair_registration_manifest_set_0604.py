#!/usr/bin/env python3
"""Regression: RE-004-i3908-spot-pair-registration verify.py must reject a MANIFEST that omits packet files."""
import hashlib, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-spot-pair-registration"

def main():
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        shutil.copy(PACKET / "verify.py", packet / "verify.py")
        (packet / "emulate.py").write_text("def main(argv):\n    return 0\n")
        (packet / "README.md").write_text("x\n")
        readme_hash = hashlib.sha256(b"x\n").hexdigest()
        # Manifest lists only README.md; emulate.py/verify.py are omitted.
        (packet / "MANIFEST.sha256").write_text(f"{readme_hash}  README.md\n")
        run = subprocess.run([sys.executable, "-B", str(packet / "verify.py")],
                             capture_output=True, text=True)
        assert run.returncode != 0 and "manifest file set mismatch" in run.stdout, run.stdout + run.stderr
    print("PASS manifest set mismatch rejected")

if __name__ == "__main__":
    main()
