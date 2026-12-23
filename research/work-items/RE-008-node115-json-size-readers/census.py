#!/usr/bin/env python3
"""Compare, register and recheck this packet's functions with the checks of RE-008-node115-json-second-band.

census.py --write DIR[,DIR] | --register | --verify [--rebuild DIR[,DIR]]
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("second_band", HERE.parent / "RE-008-node115-json-second-band/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

if __name__ == "__main__":
    base.main(HERE)
