#!/usr/bin/env python3
"""Fill and audit the last relocation fields of the action-wire windows (#3912), slice d.

Usage: rebuild.py --check | --self-test | --write | --apply. The code is in RE-001-node115-relocation-engine/engine.py.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-relocation-engine"))
import engine  # noqa: E402

if __name__ == "__main__":
    engine.main(packet=HERE)
