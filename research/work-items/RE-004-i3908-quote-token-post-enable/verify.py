#!/usr/bin/env python3
"""Re-derive this packet from the pinned #115 bytes: emulate.py --verify and --self-test, then the manifest."""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import emulate  # noqa: E402

if __name__ == "__main__":
    status = emulate.main(["--verify"])
    status |= emulate.main(["--self-test"])
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'reserves.tsv', 'summary.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, rel = line.split(None, 1)
        if hashlib.sha256((HERE / rel).read_bytes()).hexdigest() != digest:
            print("manifest mismatch:", rel)
            status = 1
    print("verify:", "ok" if status == 0 else "FAILED")
    sys.exit(status)
