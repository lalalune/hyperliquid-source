#!/usr/bin/env python3
"""Blind placement of 22 transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in alone.py; build, records and command line are those of raw_equal.py of the first wave.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import alone  # noqa: E402

raw_equal, closure = alone.raw_equal, alone.raw_equal.closure


def packet(name):
    """verify.py of an unwind packet, for its HARNESSES."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), HERE.parent / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.HARNESSES


FIRST = packet('RE-006-node115-transport-unwind-closure-dec24')
THIRD = packet('RE-006-node115-transport-4of4-dec24-unwind-wave3')
FOURTH = packet('RE-006-node115-transport-4of4-dec24-unwind-wave4')
# The cached argument cell of RE-001-node115-foundation-build-mode. An input, as in the second storage wave.
alone.Placer.CELLS = {'_ZN12node115_base10build_mode9ARGUMENTS': 0x64f01c0}
alone.ROLES.update({'maybe_block_in_place': 'maybe_block_in_place'})

HARNESSES = {
    'connect': (FIRST['connect'], 'connect_poll'), 'greeting-two-pass': (THIRD['greeting-two-pass'], 'greeting_two_pass'),
    'channel-error': (FOURTH['channel-error'], 'driver'), 'shared-encode': (FOURTH['shared-encode'], 'rejection'),
    'timed-decode': (lambda out, env: [closure.cargo(HERE / 'harness/timed-decode', out, env)], 'timed_decode')}
WINDOWS = {
    **dict.fromkeys((0x5829720, 0x58297a0, 0x58298a0, 0x5829a20, 0x582a2a0), ('connect', None, None)),
    0x232b9b0: ('greeting-two-pass', None, None), 0x4775560: ('channel-error', None, None),
    **dict.fromkeys((0x5860f30, 0x5861230, 0x58613b0, 0x5861530, 0x58616b0, 0x5861830, 0x5861b30, 0x5861cb0),
                    ('shared-encode', None, None)),
    **dict.fromkeys((0x58606f0, 0x5860830, 0x5860970, 0x5860a90, 0x5860bb0, 0x5860cd0, 0x5860e10),
                    ('timed-decode', None, None))}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
