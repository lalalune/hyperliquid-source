#!/usr/bin/env python3
"""Control for RE-005-i3912-eip712-encode-digests: the same sources with the digest printed as hex in the driver."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
FIELDS = ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-fields"
BYTES = ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-bytes"
WORK = ROOT / "work/i3912/eip712-encode-digests-controls/driver-hex-print"
DEBUG = "e);"
HEX = "e.iter().map(|b| format!(\"\x7b:02x\x7d\", b)).collect::<String>());"


def main() -> None:
    driver = (PACKET / "driver.rs").read_text(encoding="utf-8")
    assert driver.count("\x7b:?\x7d\", e);") == 40
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "driver.rs").write_text(driver.replace("\x7b:?\x7d\", e);", "\x7b\x7d\", " + HEX), encoding="utf-8")
    env = dict(os.environ, TYPED_SRC=str(BYTES / "typed.rs"), DRIVER_SRC=str(WORK / "driver.rs"))
    subprocess.run(["bash", str(FIELDS / "build.sh"), str(WORK / "build")], cwd=ROOT, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--count", str(WORK / "build/1")], cwd=ROOT,
                         check=True, capture_output=True, text=True).stdout
    print("control driver-hex-print: " + out.strip())


if __name__ == "__main__":
    main()
