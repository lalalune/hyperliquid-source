"""RE-001: serde Serialize of the line-writer record {blockNumber, index} in node #115 (0x5b57620, 278 B).

  rebuild.py --check       compare the committed body with the target FDE and resolve every relocation
  rebuild.py --rebuild     rebuild the probe of RE-012-node115-tuple-line-writers and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

The probe is built with -Z mutable-noalias=no (RUSTC_BOOTSTRAP=1). With the default flags the same source
gives 284 B; see README.md. The body stays unlinked; operands are read from #115 and checked, not placed.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet  # noqa: E402

PROBE = ROOT / "research/work-items/RE-012-node115-tuple-line-writers/probe"


def build(harness, w):
    """Copy the probe and the vendored crates it patches in (as its build.sh does), then cargo build --release."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        shutil.copytree(PROBE, tmp / "probe")
        shutil.copytree(ROOT / "src/node115-base/vendor/chrono-0.4.38", tmp / "probe/chrono")
        shutil.copytree(ROOT / "src/node-runtime/vendor", tmp / "probe/vendor")
        flags = "-C save-temps" + (" -Z mutable-noalias=no" if w["units"] else "")
        env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS=flags, RUSTC_BOOTSTRAP="1",
                   CARGO_TARGET_DIR=str(tmp / "target"))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=tmp / "probe", check=True, capture_output=True, env=env)
        objs = sorted((tmp / "target/release/deps").glob("hl-*.o"))
        return [f for o in objs for f in fde_packet.Obj(o.read_bytes()).functions()]


PLACE = dict(lib="probe", prog="probe", units=1, va=0x5b57620,
             symbol=r"5PlaceNtNtC\w+_10serde_core3ser9Serialize9serialize", callees={})
WINDOWS = [PLACE]
NEGATIVES = [
    ("the same probe with the default flags (mutable noalias on)", dict(PLACE, units=0)),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
