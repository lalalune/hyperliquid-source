"""sweep_edits.py OUT PLAN: sweep_features.py of the features packet with the edits.json of this packet."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-harness-rematch-features"))
import sweep_features  # noqa: E402

if __name__ == "__main__":
    sweep_features.HERE = HERE
    sweep_features.main(*sys.argv[1:])
