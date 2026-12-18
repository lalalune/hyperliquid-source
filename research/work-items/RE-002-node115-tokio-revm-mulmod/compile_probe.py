"""Build MULMOD comparison probes using the pinned REVM library harness."""
from hashlib import sha256
from pathlib import Path
import sys

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-002-node115-tokio-revm-storage-copy")
assert sha256((BASE/"build.py").read_bytes()).hexdigest() == "4b9993ddeee5498e4e0f31d13cb1c56420e0a9673e032fe682567442ed57b522"
sys.path.insert(0, str(BASE.resolve()))
import build

build.CASES = {
    "two": ("empty", "owned", 2),
    "three": ("empty", "owned", 3),
    "single": ("empty", "owned", 1),
    "full": ("empty", "owned", 16),
    "cache": ("cache", "owned", 2),
}


if __name__ == "__main__":
    build.main()
