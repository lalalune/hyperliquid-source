#!/usr/bin/env python3
"""Fill and audit the relocation fields of the bridge window 0x2922b10 (#3917).

Usage: rebuild.py --check | --self-test | --write | --apply. The code is in RE-001-node115-relocation-engine/engine.py.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
                       / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

if __name__ == "__main__":
    engine.main(packet=HERE)
