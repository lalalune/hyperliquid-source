"""RE-002: <secp256k1::Error as core::fmt::Display>::fmt in node #115 (0x5c4de90, 318 B), relocation-qualified.

  rebuild.py --check       compare the committed body with the target FDE and resolve every relocation
  rebuild.py --rebuild     rebuild harness/ (Cargo, secp256k1 =0.31.1, rustc 1.95.0, ThinLTO) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

The body stays unlinked; the jump table and string operands are read from #115 and checked, not placed.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet  # noqa: E402


def build(harness, w):
    """cargo build --release --offline --locked with the harness profile; returns the ThinLTO object functions."""
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
                        "--manifest-path", str(harness / "Cargo.toml"), "--target-dir", tmp],
                       check=True, capture_output=True, env=env)
        objs = sorted((Path(tmp) / "release/deps").glob("app-*.o"))
        return [f for o in objs for f in fde_packet.Obj(o.read_bytes()).functions()]


DISPLAY = dict(lib="Cargo.toml", prog="src/main.rs", units=0, va=0x5c4de90,
               symbol=r"secp256k1..Error\$u20\$as\$u20\$core..fmt..Display\$GT\$3fmt", callees={})
WINDOWS = [DISPLAY]
NEGATIVES = [
    ("Display body against the neighbouring core LayoutError::fmt FDE", dict(DISPLAY, va=0x5c4de70)),
    ("Display body against the secp256k1-sys 0.11.0 Display FDE", dict(DISPLAY, va=0x5c4e4c0)),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
