#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Project interpreted #115 results into *legal* revm values for the Rust runner."""
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'tools'))
import re11_storage_cache_load115 as ref

counts = Counter()


def boolean(v):
    return str(int(bool(v)))


def slot(row, tx):
    if row is None:
        return '-'
    # Project raw transaction IDs by equality. Do not transmute invalid
    # NonMaxU32 or bool values from synthetic corruption/boundary cases.
    return ','.join((row[32:64].hex(), row[64:96].hex(),
                     boolean(int.from_bytes(row[96:100], 'little') == tx),
                     boolean(row[100])))


def result(db, account):
    tag, inner, *tail = db
    if tag == 2:
        # A synthetic out-of-range error variant has the same logical
        # zero result. Do not construct an invalid Rust enum.
        return f'err{min(inner, 4)}'
    if account:
        return 'some' if tag else 'none'
    return struct.pack('<4Q', inner, *tail).hex() if tag & 1 else 'none'


def project(i, c, got):
    key, address, tx = c['key'], c['addr'], c['txid']
    before = next((p for p in c['storage'].slots.values() if p[:32] == key), None)
    after = next((p for _, p in got['storage'][-1] if p[:32] == key), None)
    warm = next((e for e in c['warm'].slots.values() if e.addr == address), None)
    member = warm is not None and key in warm.inner.slots.values()
    reads = ''.join({'account_db': 'a', 'storage_db': 's'}.get(e[0], '') for e in got['events'])
    journal = got['journal'][len(c['journal']):]
    assert len(journal) <= 1
    for e in journal:
        assert e[0] == 9 and e[1:21] == address and e[24:56] == key
    assert got['storage'][2] - c['storage'].items == (after is not None) - (before is not None)
    counts['return_' + str(got['ret'][0])] += 1
    counts['db_' + (reads or 'none')] += 1
    counts['occupied' if before is not None else 'vacant'] += 1
    counts['journal_push'] += len(journal)
    if 'a' in reads:
        counts['account_' + result(c['acct_result'], True)] += 1
    if 's' in reads:
        value = result(c['storage_result'], False)
        counts['slot_' + ('some' if len(value) == 64 else value)] += 1
    if (c['skip_reg'] & 255) > 1 or not tx or any(
            w[0] > 2 or (w[0] == 2 and w[1] > 4)
            for w in (c['acct_result'], c['storage_result'])) or (
            before is not None and (before[100] > 1 or not any(before[96:100]))):
        counts['noncanonical_input'] += 1
    cols = [str(i), address.hex(), key.hex(), boolean(c['skip_reg'] & 255),
            boolean(c['status'] & 1), boolean(c['mode']), boolean(warm is not None),
            boolean(member), slot(before, tx), result(c['acct_result'], True),
            result(c['storage_result'], False), str(got['ret'][0]), reads or '-',
            str(len(journal)), slot(after, tx)]
    return '\t'.join(cols) + '\n'


if not __debug__:
    raise RuntimeError('assertions required')
image = ref.Image(ref.BINARY.read_bytes())
rows, bad, _ = ref.evaluate(image)
assert not bad and len(rows) == 4200
# The Python model is checked by evaluate but never supplies expected columns.
data = ''.join(project(i, c, got) for i, c, _, got, _ in rows).encode()
out = Path(sys.argv[2])
out.mkdir(exist_ok=True)
(out / 'vectors.tsv').write_bytes(data)
summary = dict(rows=len(rows), disagreements=bad, counters=counts,
               target=ref.SHA256, vectors_sha256=hashlib.sha256(data).hexdigest())
(out / 'vectors.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
print(json.dumps(summary, sort_keys=True))
