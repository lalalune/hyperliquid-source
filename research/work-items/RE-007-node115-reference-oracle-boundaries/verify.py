#!/usr/bin/env python3
"""Static #115 branch expectations; runs reconstructed Rust only, never the capture."""
import hashlib
import itertools
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records


def require(ok, message):
    if not ok:
        raise ValueError(message)


PIN_KEYS = {"0x451210", "0x450170", "0x458dc8", "0x458d50", "0x459010",
            "0x366fa53", "0x366fa60", "0x366fb4d"}
CALL_KEYS = {"0x366f920", "0x366f966", "0x366fb47", "0x366fbca",
             "0x366f93f", "0x366f9cf", "0x366fa0c", "0x366fae6",
             "0x366fb10", "0x366fb18"}


def records_mismatch(records):
    """Pin/call key sets that are not exactly as recorded, else None.
    Only present entries used to be checked, so deleting a pin or one
    of the ten calls still verified."""
    if set(records["pins"]) != PIN_KEYS or set(records["calls"]) != CALL_KEYS:
        return (sorted(set(records["pins"]) ^ PIN_KEYS),
                sorted(set(records["calls"]) ^ CALL_KEYS))
    return None


def view(data, va, size):
    s = next(s for s in sections(data) if s['address'] <= va and va + size <= s['address'] + s['size'] and s['name'] != '.bss')
    return data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + size]


def bindings(data, records):
    for va, raw in records['pins'].items():
        require(view(data, int(va, 16), len(bytes.fromhex(raw))).hex() == raw, 'instruction/constant ' + va)
    sec = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    rela = {a: c for a, k, c in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]) if k == 8}
    starts = {r['start'] for r in eh_frame_records(data)[1]}
    for site, call in records['calls'].items():
        size = len(bytes.fromhex(call['bytes']))
        raw = view(data, int(site, 16), size)
        require(raw.hex() == call['bytes'], 'call instruction')
        dest = int(call['destination'], 16)
        if size == 6:
            slot = int(site, 16) + 6 + struct.unpack('<i', raw[2:])[0]
            require(slot == int(call['slot'], 16) and rela[slot] == dest and dest in starts, 'call destination')
        else:
            require(raw[0] == 0xe8 and int(site, 16) + 5 + struct.unpack('<i', raw[1:])[0] == dest and dest in starts, 'direct call destination')


def double(bits):
    return struct.unpack('<d', struct.pack('<Q', bits))[0]


def bits(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]


def fixtures(data):
    # Model the actual punpckldq/subpd/addsd unsigned conversion, including
    # rounding at each double operation, rather than borrowing Rust casts.
    tags = struct.unpack('<II', view(data, 0x451210, 8))
    bias = struct.unpack('<dd', view(data, 0x450170, 16))
    def unsigned(x):
        low = double((tags[0] << 32) | (x & 0xffffffff)) - bias[0]
        high = double((tags[1] << 32) | (x >> 32)) - bias[1]
        return high + low
    minus_one = struct.unpack('<d', view(data, 0x458dc8, 8))[0]
    prices = [(None, 100), (100, None), (0, 100), (100, 0), (100, 100),
              (100, 125), (125, 100), (1, 2**64-1), (2**64-1, 1),
              (2**53, 2**53+1), (2**63-1, 2**63+1), (2**64-2, 2**64-1)]
    thresholds = [-math.inf, -1.0, -0.0, 0.0, math.nan, 0.25,
                  math.nextafter(0.25, 0), math.nextafter(0.25, math.inf), math.inf]
    clocks = [(-1, 0.0), (0, 0.0), (5_000_000_000, 5.0), (5_000_000_001, 5.0),
              (1, math.nan), (1, math.inf), (0, -1.0)]
    lines = ['# mode ref cur threshold_bits now_ns duration_bits flagged alert cleared first_ns last_ns']
    for (r, c), threshold, (now, duration), mode in itertools.product(prices, thresholds, clocks, range(4)):
        enabled = mode == 0
        clear = False
        if mode != 3 and r is not None and c is not None and r != 0:
            # cur=0 yields +inf in the capture; no finite or infinite threshold
            # is strictly greater. MAXSD maps NaN threshold to its zero operand.
            dev = math.inf if c == 0 else unsigned(max(r,c)) / unsigned(min(r,c)) + minus_one
            bound = 0.0 if math.isnan(threshold) or threshold <= 0 else threshold
            clear = bound > dev  # UCOMISD + JBE: unordered also takes violation.
        elapsed = max(now // 1_000_000_000 + (now % 1_000_000_000) / 1e9, 0.0)
        alert = mode != 3 and not clear and enabled and elapsed > duration
        flagged = mode != 3 and not clear and enabled
        first, last = ('none', 'none') if clear else ('0', '0' if mode == 3 else str(now))
        vals = [mode, 'none' if r is None else r, 'none' if c is None else c,
                bits(threshold), now, bits(duration), int(flagged), int(alert), int(clear), first, last]
        lines.append(' '.join(map(str, vals)))
    return '\n'.join(lines) + '\n'


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    r = json.loads((HERE / 'records.json').read_text())
    require(hashlib.sha256(data).hexdigest() == r['target_sha256'], 'target digest')
    extents = {x['start']: x['end'] for x in eh_frame_records(data)[1]}
    require(extents[r['start']] == r['end'], 'FDE extent')
    require(hashlib.sha256(view(data, r['start'], r['end'] - r['start'])).hexdigest() == r['body_sha256'], 'body digest')
    bad = records_mismatch(r)
    require(bad is None, 'records pin/call set mismatch: %s' % (bad,))
    bindings(data, r)
    print('Node #115', r['target_sha256'], '740-byte FDE and all ten call destinations verified', flush=True)
    for label, field in [('branch', '0x366fa60'), ('infinity', '0x459010')]:
        bad = json.loads(json.dumps(r))
        raw = bytearray.fromhex(bad['pins'][field]); raw[-1] ^= 1
        bad['pins'][field] = raw.hex()
        try: bindings(data, bad)
        except ValueError: print('rejected', label, flush=True)
        else: raise AssertionError('accepted corrupted ' + label)
    bad = json.loads(json.dumps(r)); bad['calls']['0x366fb47']['destination'] = '0x366f900'
    try: bindings(data, bad)
    except ValueError: print('rejected different valid-FDE callee', flush=True)
    else: raise AssertionError('accepted wrong callee')
    expected = fixtures(data)
    if '--write-fixtures' in sys.argv:
        (HERE / 'cases.txt').write_text(expected)
        return
    require((HERE / 'cases.txt').read_text() == expected, 'static fixtures drifted')
    print('static edge cases:', len(expected.splitlines()) - 1, flush=True)
    subprocess.run(['rustc', '+1.95.0', '--version'], check=True, cwd=ROOT)
    hashes = []
    for i in range(2):
        target = ROOT / 'work/risk-3916-a' / f'clean-{i}'
        if target.exists(): shutil.rmtree(target)
        subprocess.run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--manifest-path',
                        'src/clearinghouse/Cargo.toml', '--target-dir', str(target),
                        '--test', 'reference_oracle_binary_boundaries'], cwd=ROOT, check=True)
        exe = next(p for p in (target / 'debug/deps').glob('reference_oracle_binary_boundaries-*') if p.suffix == '')
        hashes.append(hashlib.sha256(exe.read_bytes()).hexdigest())
    # Different target paths can appear in debug info; functional reproducibility
    # is the claim, not executable byte equality.
    print('two clean build test executable hashes:', *hashes, flush=True)
    subprocess.run([sys.executable, 'tools/byte_window_overlaps.py'], cwd=ROOT, check=True)
    print('PASS; no window registered, no byte credit, no gate change', flush=True)

if __name__ == '__main__':
    main()
