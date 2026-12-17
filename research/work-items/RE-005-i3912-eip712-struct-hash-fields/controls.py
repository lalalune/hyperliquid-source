#!/usr/bin/env python3
"""Negative controls: rebuild two wrong variants and count matching struct hashes."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BASE = Path(sys.argv[1] if len(sys.argv) > 1 else "work/i3912/eip712-struct-hash-field-controls")
TYPED = (PACKET / "typed.rs").read_text(encoding="utf-8")
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
VARIANTS = {
    "agent-name-plain-string": (
        [("pub agent_name: Option<String>,", "pub agent_name: String,"),
         ("fields::agent_name_token(&self.agent_name)", "Token::String(self.agent_name.clone())")],
        [("agent_name: Some(\"s\".to_string())", "agent_name: \"s\".to_string()")],
    ),
    "enum-display-pad": ([("write!(f, \"{}\", name)", "f.pad(name)")], []),
}
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
for name, (typed_edits, driver_edits) in VARIANTS.items():
    t, d = TYPED, DRIVER
    for old, new in typed_edits:
        assert old in t, (name, old)
        t = t.replace(old, new)
    for old, new in driver_edits:
        assert old in d, (name, old)
        d = d.replace(old, new)
    out_dir = ROOT / BASE / name
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "typed.rs").write_text(t, encoding="utf-8")
    (out_dir / "driver.rs").write_text(d, encoding="utf-8")
    subprocess.run(["bash", str(PACKET / "build.sh"), str(BASE / name / "b")], cwd=ROOT, check=True, capture_output=True,
                   env=dict(env, TYPED_SRC=str(BASE / name / "typed.rs"), DRIVER_SRC=str(BASE / name / "driver.rs")))
    out = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--count", str(BASE / name / "b" / "1")],
                         cwd=ROOT, env=env, check=True, capture_output=True, text=True).stdout.strip()
    print(f"control {name}: {out.split(': ', 1)[1]}")
