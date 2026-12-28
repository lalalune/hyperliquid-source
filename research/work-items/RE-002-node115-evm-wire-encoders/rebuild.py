#!/usr/bin/env python3
"""Compare the compiled EVM wire encoders with #115.

The procedure, the evidence rules and scope.txt are those of RE-002-node115-trading-state-encoders/rebuild.py;
only the crate, the build and the output paths differ. Arguments as there.
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'TS', HERE.parent / 'RE-002-node115-trading-state-encoders' / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
packet.HERE = HERE
packet.REL = HERE.relative_to(packet.ROOT).as_posix()
packet.CRATE = packet.base.CRATE = 'evm_wire_encoders'
packet.SHARD = 'research/byte-windows/evm-wire-encoders.json'
packet.FIXED = Path('/tmp/node115-re002-evm-wire-encoders')
packet.BUILDS = (('', 16),)
packet.SLUG = 'evm-wire-encode'
packet.LABEL = 'EVM wire'
packet.COMPONENTS = json.loads((HERE / 'components.json').read_text(encoding="utf-8"))

if __name__ == '__main__':
    packet.main()
