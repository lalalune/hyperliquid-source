"""RE-002: drop_in_place<jsonrpsee_types::ResponsePayload<alloy_rpc_types_eth::FeeHistory>> in node #115
(0x22fb1b0, 317 B), relocation-qualified.

  rebuild.py --check       compare the committed body with the target FDE and resolve every relocation
  rebuild.py --rebuild     rebuild harness/ (Cargo, jsonrpsee-types =0.24.7, alloy-rpc-types-eth =2.1.1, rustc 1.95.0,
                           ThinLTO) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

The body stays unlinked; call destinations are read from #115 and checked, not placed.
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


DROP = dict(lib="Cargo.toml", prog="src/main.rs", units=0, va=0x22fb1b0,
            symbol=r"drop_in_place\$LT\$jsonrpsee_types..response..ResponsePayload\$LT\$alloy_rpc_types_eth..fee..FeeHistory",
            callees={})
WINDOWS = [DROP]
NEGATIVES = [
    ("the drop glue against the second ResponsePayload drop caller 0x22f9780", dict(DROP, va=0x22f9780)),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
