#!/usr/bin/env python3
"""Blind relocation placement of transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import raw_equal  # noqa: E402

closure, WI = raw_equal.closure, raw_equal.closure.WI
# window -> (harness, unit of the linked program that holds the function, literal the function names). The unit is given
# when several units have the code; the literal when closures of one unit differ only in it. Both are inputs, not results.
READ, READ_TO_STRING = b'\x06read: ', b'\x10read_to_string: '
WINDOWS = {
    **dict.fromkeys((0x16e5e20, 0x24a9a20, 0x5a35410, 0x16eee50, 0x2503400), ('ip-semaphore', None, None)),
    **dict.fromkeys((0x1504280, 0x422eac0, 0x4773910, 0x15041b0, 0x47739c0), ('ip-config-reader', 'model', None)),
    **dict.fromkeys((0x422ecc0, 0x4773b10), ('ip-config-reader', 'model', READ)),
    **dict.fromkeys((0x26a40c0, 0x50dd470), ('ip-config-reader', 'reload', READ)),
    0x26a4140: ('ip-config-reader', 'reload', READ_TO_STRING),
    **dict.fromkeys((0x26a4020, 0x50dd570), ('ip-config-reader', 'reload', None)),
    **dict.fromkeys((0x26a8c60, 0x57d7770), ('async-greeting', None, None)),
    0x2cede00: ('a-frame-send', None, None), 0x26ae7c0: ('evm-decode', None, None)}


def crate(folder, flags=''):
    return lambda out, env: [closure.cargo(folder, out, dict(env, RUSTFLAGS=flags) if flags else env)]


HARNESSES = {  # name -> (build, program)
    'ip-semaphore': (crate(WI / 'RE-006-node115-transport-4of4-dec24-unwind-wave2/harness/ip-semaphore',
                           '--cfg node115_observer_layout'), 'ip_semaphore_constructor'),
    'ip-config-reader': (crate(HERE / 'harness/ip-config-reader'), 'ip_config_reader'),
    'async-greeting': (crate(HERE / 'harness/async-greeting'), 'greetings'),
    'a-frame-send': (crate(WI / 'RE-012-i3911-a-frame-send'), 'driver'),
    'evm-decode': (crate(HERE / 'harness/evm-decode'), 'evm_decode')}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
