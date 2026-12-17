#!/usr/bin/env python3
"""Negative controls: rebuild three wrong typed.rs variants and count matching builders."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BASE = Path(sys.argv[1] if len(sys.argv) > 1 else "work/i3912/eip712-controls")
SRC = (PACKET / "typed.rs").read_text(encoding="utf-8")
VARIANTS = {
    "pub-key-helper": ("\nfn key(raw: &str)", "\npub fn key(raw: &str)"),
    "gov-vote-id-uint64": ('(key("id"), ParamType::FixedBytes(32))', '(key("id"), ParamType::Uint(64))'),
    "system-allocator": ("#[global_allocator]", "// no global_allocator"),
}
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
for name, (old, new) in VARIANTS.items():
    assert SRC.count(old) >= 1, name
    d = ROOT / BASE / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "typed.rs").write_text(SRC.replace(old, new), encoding="utf-8")
    subprocess.run(["bash", str(PACKET / "build.sh"), str(BASE / name / "b")], cwd=ROOT,
                   env=dict(env, TYPED_SRC=str(BASE / name / "typed.rs")), check=True, capture_output=True)
    out = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--count", str(BASE / name / "b" / "1")],
                         cwd=ROOT, env=env, check=True, capture_output=True, text=True).stdout.strip()
    print(f"control {name}: {out.split(': ', 1)[1]}")
