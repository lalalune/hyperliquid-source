#!/usr/bin/env python3
"""Regression: verify.py must reject a MANIFEST that omits packet files."""
import contextlib, hashlib, importlib.util, io, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-decimal-keyed-group-sum-115"

def main():
    spec = importlib.util.spec_from_file_location("dk_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        (packet / "README.md").write_text("x\n")
        (packet / "records.json").write_text("{}\n")
        readme_hash = hashlib.sha256(b"x\n").hexdigest()
        (packet / "MANIFEST.sha256").write_text(f"{readme_hash}  README.md\n")
        binary = packet / "fake.bin"; binary.write_bytes(b"fake")
        mod.PACKET_DIR, mod.BINARY = packet, binary
        mod.SHA256 = hashlib.sha256(b"fake").hexdigest()
        mod.REPO_ROOT = packet
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mod.main()
        assert rc == 1 and "manifest file set mismatch" in err.getvalue(), (rc, out.getvalue(), err.getvalue())
    print("PASS manifest set mismatch rejected")

if __name__ == "__main__":
    main()
