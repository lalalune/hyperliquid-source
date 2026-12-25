"""Replay or rebuild this packet with the engine of RE-012-node115-state-encoders.

harness/share-generics.sh is the RUSTC_WRAPPER of the build: it gives crate task_up -Zshare-generics=yes, so the
harness reuses that crate's Arc<Shared>::drop_slow through the GOT as node 115 does. The engine copies this environment.
"""
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-state-encoders"))
from engine import main  # noqa: E402

if __name__ == "__main__":
    os.environ["RUSTC_WRAPPER"] = str(HERE / "harness" / "share-generics.sh")
    main(HERE)
