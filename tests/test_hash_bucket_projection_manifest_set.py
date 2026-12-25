#!/usr/bin/env python3
"""Regression: verify.py must reject a MANIFEST that omits packet files."""
import contextlib, hashlib, importlib.util, io, json, shutil, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-hash-bucket-projection-115"

def main():
    spec = importlib.util.spec_from_file_location("hb_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); packet = root / "packet"; packet.mkdir()
        (packet / "README.md").write_text("x\n")
        (packet / "records.json").write_text(json.dumps({"window": {"artifact_sha256": "0" * 64}}))
        digest = hashlib.sha256(b"fake").hexdigest()
        (packet / "records.json").write_text(json.dumps({"window": {"artifact_sha256": digest}}))
        readme_hash = hashlib.sha256(b"x\n").hexdigest()
        # Manifest lists only README.md; records.json is a packet file it omits.
        (packet / "MANIFEST.sha256").write_text(f"{readme_hash}  README.md\n")
        (root / "work").mkdir(); (root / "work/hl-node-115.bin").write_bytes(b"fake")
        (root / "provenance").mkdir()
        (root / "provenance/artifacts.json").write_text(json.dumps(
            {"files": [{"path": "artifacts/node/115/hl-node", "sha256": digest}]}))
        mod.HERE, mod.ROOT, mod.DIGEST = str(packet), str(root), digest
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                mod.main()
        except SystemExit:
            pass
        assert "manifest file set mismatch" in out.getvalue(), out.getvalue()
    print("PASS manifest set mismatch rejected")

if __name__ == "__main__":
    main()
