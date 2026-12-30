#!/usr/bin/env python3
"""RE-002 #11387: DT_NEEDED of node #115 in order, against the probe and any hl-node build. MIT, offline, static.

  check.py [HL_NODE_BINARY]      exit 1 if the order of the binary differs from #115
"""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def needed(data):
    """The strings of DT_NEEDED in file order (ELF64, little endian)."""
    if data[:6] != b'\x7fELF\x02\x01':
        raise SystemExit('not an ELF64 file')
    offset, = struct.unpack_from('<Q', data, 32)
    count, = struct.unpack_from('<H', data, 56)
    heads = [struct.unpack_from('<IIQQQQQQ', data, offset + 56 * i) for i in range(count)]
    dynamic = next(h for h in heads if h[0] == 2)
    tags = [struct.unpack_from('<QQ', data, dynamic[2] + i) for i in range(0, dynamic[5], 16)]
    tags = tags[:tags.index(next(t for t in tags if t[0] == 0))]
    strings = next(v for t, v in tags if t == 5)
    base = next(strings - h[3] + h[2] for h in heads if h[0] == 1 and h[3] <= strings < h[3] + h[5])
    return [data[base + v:data.index(b'\0', base + v)].decode() for t, v in tags if t == 1]


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET:
        raise SystemExit('wrong target')
    want = needed(data)
    print('#115:', ' '.join(want))
    ok, first = True, want[0]
    for line in (HERE / 'probe.log').read_text(encoding="utf-8").splitlines():
        case, libraries = line.rsplit(': ', 1)
        libraries = libraries.split()
        # The first reference decides: `extern crate`, then `use`, then paths in code.
        tls_first = case.endswith(('extern crate http', 'one crate in between, http first')) or \
            case.startswith('code names http') and 'use names db' not in case
        same = libraries == [x for x in want if x in libraries]
        ok &= same == tls_first and (libraries[0] == first) == tls_first
        print(f'probe, {case}: order of #115={same}')
    for name in sys.argv[1:]:
        got = needed(Path(name).read_bytes())
        ok &= got == want
        print('candidate:', ' '.join(got), f'equal={got == want}')
    print('OK' if ok else 'FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
