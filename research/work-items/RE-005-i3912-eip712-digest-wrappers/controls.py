#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-eip712-digest-wrappers: the driver with one source choice reverted."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / "work/i3912/eip712-digest-wrappers-controls"
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
DEVICE = "    let mut words: Vec<u64> = black_box(Vec::new());\n    words.reserve(black_box(7));\n    black_box(&words);\n"
BODY = "    let h = t.encode_eip712().map_err(|e| e.to_string())?;\n    Ok(h)\n"
CONTROLS = dict([
    ("no-reserve-device", DRIVER.replace(DEVICE, "")),
    ("map-err-without-question-mark", DRIVER.replace(BODY, "    t.encode_eip712().map_err(|e| e.to_string())\n")),
])


def main() -> None:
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
        print("control %s: %s" % (name, out.strip()))


if __name__ == "__main__":
    main()
