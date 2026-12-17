"""Replay or rebuild this packet (see engine.py)."""
from pathlib import Path

from engine import main

if __name__ == "__main__":
    main(Path(__file__).resolve().parent)
