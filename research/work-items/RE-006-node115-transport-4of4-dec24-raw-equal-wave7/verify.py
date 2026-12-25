#!/usr/bin/env python3
"""Blind placement of 15 transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in ranges.py; build, records and command line are those of raw_equal.py of the first
transport wave. The harnesses are those of the unwind packets.
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ranges  # noqa: E402

ranges.Placer.NAMES = json.loads((HERE / 'names.json').read_text())


def packet(name):
    """verify.py of an unwind packet, for its HARNESSES."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), HERE.parent / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.HARNESSES


FIRST = packet('RE-006-node115-transport-unwind-closure-dec24')
SECOND = packet('RE-006-node115-transport-4of4-dec24-unwind-wave2')
FOURTH = packet('RE-006-node115-transport-4of4-dec24-unwind-wave4')
FIFTH = packet('RE-006-node115-transport-4of4-dec24-unwind-wave5')
# Functions that other packets identified in words: the cancelled connect of a socket address, the drop of
# Stream::connect, two drops of the record writer, the shutdown of the consensus task receiver.
ranges.Placer.INPUTS = {
    'SocketAddr$GT$..$u7b$$u7b$closure': (0x5a41f10,), 'Stream..connect..$u7b$$u7b$closure': (0x2caaf60,),
    'drop_in_place$LT$node115_base..record_writer..RecordWriter': (0x154f2a0, 0x4770570),
    'UnboundedReceiver$LT$messages..Task': (0x5a3b0b0,)}

HARNESSES = {
    'accept': (FIRST['accept'], 'node_port_accept'), 'request-polls': (FIRST['request-polls'], 'h'),
    'request-inlined': (FIRST['request-inlined'], 'h'), 'connect': (FIRST['connect'], 'connect_poll'),
    'greeting-debug': (FOURTH['greeting-debug'], 'greeting_debug'), 'ip-pool': (FIFTH['ip-pool'], 'ip_admission'),
    'forward-capture': (SECOND['forward-capture'], 'probe'), 'alert-save': (FIFTH['alert-save'], 'driver')}
WINDOWS = {
    0x2a9dcd0: ('accept', None, None), 0x5b270c0: ('connect', None, None), 0x5a5ba50: ('forward-capture', None, None),
    **dict.fromkeys((0x2aaece0, 0x2c8a330), ('request-polls', None, None)),
    **dict.fromkeys((0x5958200, 0x5a4aa40), ('request-inlined', None, None)),
    **dict.fromkeys((0x2c7ca40, 0x2cd3e80, 0x57d12a0, 0x5aa85a0), ('greeting-debug', None, None)),
    **dict.fromkeys((0x154f790, 0x4770830), ('ip-pool', None, None)),
    0x4783f20: ('alert-save', None, None), 0x50df4c0: ('alert-save', None, b'\x06savep ')}  # its message

if __name__ == '__main__':
    sys.exit(ranges.raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
