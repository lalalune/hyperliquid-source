#!/usr/bin/env python3
"""Regression: verify.py must reject a MANIFEST that omits packet files."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-ip-variant-json-2ff40-115"

def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        packet = root / "research/work-items/RE-001-ip-variant-json-2ff40-115"
        packet.mkdir(parents=True)
        shutil.copy(PACKET / "verify.py", packet / "verify.py")
        (packet / "README.md").write_text("x\n")
        readme_hash = hashlib.sha256(b"x\n").hexdigest()
        # Omits verify.py itself, a packet file.
        (packet / "MANIFEST.sha256").write_text(f"{readme_hash}  README.md\n")
        (root / "work").mkdir(); (root / "work/hl-node-115.bin").write_bytes(b"fake")
        (root / "provenance").mkdir()
        digest = hashlib.sha256(b"fake").hexdigest()
        (root / "provenance/artifacts.json").write_text(json.dumps(
            {"files": [{"path": "artifacts/node/115/hl-node", "sha256": digest}]}))
        proc = subprocess.run([sys.executable, str(packet / "verify.py")],
                              capture_output=True, text=True)
        assert proc.returncode != 0 and "manifest file set mismatch" in proc.stdout, proc.stdout + proc.stderr
    print("PASS manifest set mismatch rejected")

if __name__ == "__main__":
    main()
