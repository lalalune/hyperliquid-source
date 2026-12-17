#!/usr/bin/env python3
"""Rebuild the read-then-write use of `L1Map::entry` and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes. The comparison rules and the options
(--build DIR, --write, --discover) are those of RE-001-node115-foundation-l1map-insert-calls/rebuild.py.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'l1map_insert_calls_rules_exchange', HERE.parent/'RE-001-node115-foundation-l1map-insert-calls/rebuild.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.CRATE = HERE, 'l1map_exchange_probe'
rules.FAMILIES = {'exchange': r'6l1_mapINt\w+?5L1Map.*8exchangeB'}
Target, compare, run = rules.Target, rules.compare, rules.run

if __name__ == '__main__':
    rules.main()
