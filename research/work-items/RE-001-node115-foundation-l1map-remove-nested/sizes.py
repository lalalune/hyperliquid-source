#!/usr/bin/env python3
"""Print the size of every compiled L1Map::remove next to the #115 functions this packet studies."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_remove_nested', HERE/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
STUDIED = [0x4dde7e0, 0x4ddf0e0, 0x4dddf70, 0x4ddf7e0, 0x4ddfdc0]

built = packet.ops.functions(Path(sys.argv[1]))
for name in sorted(built, key=lambda n: (len(built[n][0]), n)):
    if name.endswith('6removeB6_'):
        print('built', len(built[name][0]), name)
target = packet.insert.Target()
for start in STUDIED:
    print('node115', hex(start), len(target.body(start)))
