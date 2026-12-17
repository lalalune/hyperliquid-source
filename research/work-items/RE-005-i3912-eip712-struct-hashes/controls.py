#!/usr/bin/env python3
"""Negative control: Chain and its Display defined inside typed (one pad call) instead of the network rlib."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BASE = Path(sys.argv[1] if len(sys.argv) > 1 else "work/i3912/eip712-struct-controls")
SRC = (PACKET / "typed.rs").read_text(encoding="utf-8")
INLINE_CHAIN = """#[derive(Copy, Clone, PartialEq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.pad(match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        })
    }
}
"""
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
name = "chain-in-typed-single-pad"
d = ROOT / BASE / name
d.mkdir(parents=True, exist_ok=True)
assert SRC.count("pub use network::Chain;") == 1
(d / "typed.rs").write_text(SRC.replace("pub use network::Chain;", INLINE_CHAIN), encoding="utf-8")
subprocess.run(["bash", str(PACKET / "build.sh"), str(BASE / name / "b")], cwd=ROOT,
               env=dict(env, TYPED_SRC=str(BASE / name / "typed.rs")), check=True, capture_output=True)
out = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--count", str(BASE / name / "b" / "1")],
                     cwd=ROOT, env=env, check=True, capture_output=True, text=True).stdout.strip()
print(f"control {name}: {out.split(': ', 1)[1]}")
