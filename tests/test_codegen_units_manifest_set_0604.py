#!/usr/bin/env python3
"""Regression: RE-002-i11391-codegen-units-sweep verify.py must reject a MANIFEST that omits packet files."""
import hashlib, importlib.util, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11391-codegen-units-sweep"

def main():
    spec = importlib.util.spec_from_file_location("verify_0604", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        for name in ("cgu_compare.py", "tokio_dealloc_check.py"):
            (packet / name).write_text("raise SystemExit(0)\n")
        (packet / "README.md").write_text("x\n")
        readme_hash = hashlib.sha256(b"x\n").hexdigest()
        # Manifest lists only README.md; the packet scripts are omitted.
        (packet / "MANIFEST.sha256").write_text(f"{readme_hash}  README.md\n")
        mod.HERE = packet
        assert mod.main(["unused-root"]) == 1, "manifest omitting packet files was accepted"
    print("PASS manifest set mismatch rejected")

if __name__ == "__main__":
    main()
