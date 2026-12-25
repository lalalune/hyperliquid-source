#!/usr/bin/env python3
"""Select equal, unregistered data objects from Wave C harness & hl-node builds and write them as data windows.

Uses RE-002-node115-data-objects-rerun/register.py unchanged with this packet's paths and shards.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rerun_register", HERE.parent / "RE-002-node115-data-objects-rerun/register.py")
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.NAME = HERE, HERE.name
rules.PREFIX, rules.TAIL = "node115-dobj6-", "-data-objects-harnesses-w2.json"

if __name__ == "__main__":
    rules.main()
