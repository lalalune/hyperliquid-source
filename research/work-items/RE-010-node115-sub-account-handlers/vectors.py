#!/usr/bin/env python3
"""Independent #115 createSubAccount ABI and Keccak vectors using libnettle."""
import datetime
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
source = HERE.parent / 'RE-010-node115-withdrawal-signatures/vectors.py'
spec = importlib.util.spec_from_file_location('abi', source)
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)


def vector(user, count, date, seconds, nanos):
    epoch = datetime.date(1970, 1, 1)
    ms = ((date - epoch).days * 86400 + seconds) * 1000 + nanos // 1000000
    label = b'createSubAccount'
    static = (user.rjust(32, b'\0'), abi.word(count), abi.word(max(0, ms)))
    head = abi.word(32 * (1 + len(static))) + b''.join(static)
    payload = head + abi.word(len(label)) + label.ljust(32, b'\0')
    digest = abi.keccak(payload)
    return f'{user.hex()} {count} {date.toordinal()} {seconds} {nanos} {payload.hex()} {digest.hex()}\n'


def render():
    day = datetime.date(1970, 1, 1)
    user = bytes([1])*20
    records = [vector(user, i, day, 0, 0) for i in (0, 1, 2, 9, 10, 79, 80)]
    records += [vector(user, 0, day, 0, ns) for ns in (999999, 1000000, 999999999)]
    records += [vector(user, 0, day - datetime.timedelta(days=1), 86399, 999999999),
                vector(bytes(range(20)), 0x0102030405060708, datetime.date(2024, 2, 29), 81002, 123456789),
                vector(bytes([255])*20, (1 << 64) - 1, datetime.date(2099, 12, 31), 86399, 999999999)]
    return ''.join(records)


if __name__ == '__main__':
    path = HERE / 'addresses.txt'
    out = render()
    if sys.argv[1:] == ['--write']:
        path.write_text(out)
    if path.read_text() != out:
        raise SystemExit('address fixture mismatch')
    print(len(out.splitlines()), 'ABI and Keccak-256 address vectors verified')
