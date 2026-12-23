"""Replay or rebuild this packet with the engine of RE-012-node115-state-encoders."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-state-encoders"))
from engine import main  # noqa: E402

if __name__ == "__main__":
    main(HERE)
