# SPDX-License-Identifier: MIT
"""Compare retained snapshots with the #115 branch and writer expectations."""
import itertools
import sys
from pathlib import Path

if not __debug__:
    sys.exit("Run without -O")
HERE = Path(__file__).resolve().parent
BASE = Path(sys.argv[1]) if len(sys.argv) == 2 else HERE.parent / "RE-012-i3921-pair23-B-spot-queries"
ERROR = b"Failed to deserialize the JSON body into the target type"
EMPTY = b'{"balances":[]}'
ENABLED = b'{"portfolioMarginEnabled":true,"balances":[]}'


def rows(directory, name):
    return [line.split(b"\t") for line in (directory / name).read_bytes().splitlines()]


def compare(directory):
    bad = []
    names = [b"missing", b"false", b"true", b"null", b"number", b"string", b"object", b"array", b"duplicate"]
    for i, (name, row) in enumerate(zip(names, rows(directory, "decoder.tsv"), strict=True)):
        assert row[0] == name
        if row[1:] != ([b"200", EMPTY] if i < 3 else [b"422", ERROR]):
            bad.append(name.decode())
    cases = itertools.product((b"false", b"true"), repeat=3)
    controls = []
    for flags, row in zip(cases, rows(directory, "responses.tsv"), strict=True):
        assert len(row) == 4 and tuple(row[:3]) == flags
        enabled, enriched, ignore = flags
        if ignore == b"false":
            controls.append(row)
        elif row[3] != (ENABLED if enabled == b"true" else EMPTY):
            bad.append(f"ignore, enabled={enabled.decode()}, enriched={enriched.decode()}")
    return bad, controls


before, old_controls = compare(BASE)
after, new_controls = compare(HERE)
assert before == ["null", "duplicate", "ignore, enabled=false, enriched=true",
                  "ignore, enabled=true, enriched=true"]
assert after == [] and old_controls == new_controls
print("baseline: 9/13, mismatches", before)
print("patched: 13/13, four additional non-bypass controls unchanged")
