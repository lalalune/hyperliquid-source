#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-eip712-field-tokens: rebuild with one source choice reverted."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / "work/i3912/eip712-field-tokens-controls"
FIELDS = (PACKET / "fields.rs").read_text(encoding="utf-8")
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
SECOND = FIELDS[FIELDS.index("/// Build device"):]
CONTROLS = {
    "no-second-display-user": (FIELDS.replace(SECOND, ""),
                               DRIVER.replace("    let _s = fields::abstraction_string(&a);\n", "")),
    "agent-name-to-string": (FIELDS.replace("unwrap_or_default().clone()", "unwrap_or_default().to_string()"), DRIVER),
}


def main() -> None:
    for name, (fields, driver) in CONTROLS.items():
        assert fields != FIELDS or driver != DRIVER, name
        src = WORK / name
        src.mkdir(parents=True, exist_ok=True)
        (src / "fields.rs").write_text(fields, encoding="utf-8")
        (src / "driver.rs").write_text(driver, encoding="utf-8")
        env = dict(os.environ, FIELDS_SRC=str(src / "fields.rs"), DRIVER_SRC=str(src / "driver.rs"), REPS="1")
        subprocess.run(["bash", str(PACKET / "build.sh"), str(src / "build")], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL)
        out = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--count", str(src / "build/1")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        for line in out.splitlines():
            print("control %s: %s" % (name, line.split(": ", 1)[1]))


if __name__ == "__main__":
    main()
