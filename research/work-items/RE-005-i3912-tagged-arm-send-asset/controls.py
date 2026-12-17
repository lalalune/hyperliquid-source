#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-tagged-arm-send-asset: the five leading strings as plain Strings."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / "work/i3912/tagged-arm-send-asset-controls"
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
CONTROLS = dict([
    ('plain-strings', DRIVER.replace('        pub destination: Txt,\n        pub source_dex: Txt,\n        pub destination_dex: Txt,\n        pub token: Txt,\n        pub amount: Txt,', '        pub destination: String,\n        pub source_dex: String,\n        pub destination_dex: String,\n        pub token: String,\n        pub amount: String,')),
])


def main() -> None:
    assert DRIVER.count('        pub destination: Txt,\n        pub source_dex: Txt,\n        pub destination_dex: Txt,\n        pub token: Txt,\n        pub amount: Txt,') == 1
    for name, driver in CONTROLS.items():
        assert driver != DRIVER, name
        src = WORK / name
        src.mkdir(parents=True, exist_ok=True)
        (src / "driver.rs").write_text(driver, encoding="utf-8")
        env = dict(os.environ, DRIVER_SRC=str(src / "driver.rs"))
        subprocess.run(["bash", str(PACKET / "build.sh"), str(src / "build")], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--count", str(src / "build/1")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        print("control %s: %s" % (name, out.strip().split(": ", 1)[1]))


if __name__ == "__main__":
    main()
