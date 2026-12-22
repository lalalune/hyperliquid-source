"""Check the no-op waker vtables behind the three noop_clone windows (node 115, MIT).

For each window the rip-relative lea must name a 4-slot RawWakerVTable whose slot 0 is the window itself and whose
slots 1-3 name one 1-byte function that is a bare ret, as futures_task::noop_waker builds it
(RawWakerVTable::new(noop_clone, noop, noop, noop)). Reads only the pinned target. Prints one line per window.
"""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(HERE))
import match  # noqa: E402


def main():
    t = match.Target()
    census = json.loads((HERE / "census.json").read_text())
    bad = 0
    for w in census["records"]:
        a = w["start"]
        body = t.read(a, w["bytes"])
        assert body[:3] == bytes.fromhex("488d05"), hex(a)
        vt = a + 7 + struct.unpack_from("<i", body, 3)[0]
        slots = [t.relative.get(vt + 8 * k) for k in range(4)]
        noop = slots[1]
        ok = slots[0] == a and slots[1] == slots[2] == slots[3] and noop in t.fdes and t.fdes[noop] - noop == 1             and t.read(noop, 1) == bytes([0xC3]) and body[7:] == bytes.fromhex("31d2c3")
        bad += not ok
        print(hex(a), "vtable", hex(vt), "slots", [hex(s) if s else None for s in slots], "noop ret" if ok else "MISMATCH")
    print("windows", len(census["records"]), "mismatches", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
