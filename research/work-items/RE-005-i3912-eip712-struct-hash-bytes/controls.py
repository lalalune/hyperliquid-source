#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-eip712-struct-hash-bytes: other spellings of the data token."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
FIELDS = ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-fields"
WORK = ROOT / "work/i3912/eip712-struct-hash-bytes-controls"
TYPED = (PACKET / "typed.rs").read_text(encoding="utf-8")
USE = "field(bytes_token(self.data.clone()))"
CONTROLS = {
    "statement-temporary": "field(Token::Bytes(self.data.clone().to_vec()))",
    "scoped-let-clone": "field({ let d = self.data.clone(); Token::Bytes(d.to_vec()) })",
    "block-in-token": "field(Token::Bytes({ let d = self.data.clone(); d.to_vec() }))",
}


def main() -> None:
    assert TYPED.count(USE) == 2
    for name, expr in CONTROLS.items():
        src = WORK / name
        src.mkdir(parents=True, exist_ok=True)
        (src / "typed.rs").write_text(TYPED.replace(USE, expr), encoding="utf-8")
        env = dict(os.environ, TYPED_SRC=str(src / "typed.rs"))
        subprocess.run(["bash", str(FIELDS / "build.sh"), str(src / "build")], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = subprocess.run([sys.executable, str(FIELDS / "verify.py"), "--count", str(src / "build/1")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        print("control %s: %s" % (name, out.strip().split(": ", 1)[1]))


if __name__ == "__main__":
    main()
