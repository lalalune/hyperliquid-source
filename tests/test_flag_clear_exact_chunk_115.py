"""Regression: flag_clear must refuse a non-exact Chunk.

The exact-Chunk guard lived inside Chunk.entry_at, so a Chunk
subclass overriding entry_at -- or a fake non-Chunk object with
its own entry_at, or an exact Chunk with an instance-attribute
entry_at shadow -- never ran it: the walk cleared a flag on an
entry at a base the map slot does not name and broadcast as if
the pinned 0x5d52cf0 walk had run. Run from the repository root:

    python3 tests/test_flag_clear_exact_chunk_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from flag_clear_52cf0_115 import Chunk, Entry, flag_clear


def owner(chunk):
    return {"cursor": 0x1000, "chunk_end": 0x1020, "end": 0x1020,
            "slots": [0x1000, 0x1020], "chunks": {0x1000: chunk}}


def refused(chunk, entry):
    events = []
    try:
        flag_clear(owner(chunk), 100, events)
    except ValueError:
        return events == [] and entry.flag == 1
    return False


def main():
    checks = 0

    class LyingChunk(Chunk):
        def entry_at(self, address):
            return self.entries[0]

    entry = Entry(5)
    assert refused(LyingChunk(0x9999, [entry]), entry)
    checks += 1

    class FakeChunk:
        def __init__(self):
            self.entry = Entry(5)

        def entry_at(self, address):
            return self.entry

    fake = FakeChunk()
    assert refused(fake, fake.entry)
    checks += 1

    entry = Entry(5)
    shadowed = Chunk(0x9999, [entry])
    shadowed.entry_at = lambda address: entry
    assert refused(shadowed, entry)
    checks += 1

    # The exact-Chunk walk still clears and broadcasts.
    entries = [Entry(5) for _ in range(16)]
    events = []
    result = flag_clear(
        {"cursor": 0x1000, "chunk_end": 0x1200, "end": 0x1020,
         "slots": [0x1000, 0x1200],
         "chunks": {0x1000: Chunk(0x1000, entries)}}, 100, events)
    assert result == "returned" and entries[0].flag == 0
    assert events[-1].startswith("broadcast called")
    checks += 1

    print("%d checks pass" % checks)


if __name__ == "__main__":
    main()
