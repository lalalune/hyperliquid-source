"""Finish/restart-array geometry checks for block_builder_115."""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from block_builder_115 import BlockBuilder

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: " + label)


def refuses(fn, label):
    try:
        fn()
    except ValueError:
        check(True, label)
    except Exception as e:  # noqa: BLE001
        check(False, "%s (wrong %s)" % (label, type(e).__name__))
    else:
        check(False, label + " (accepted)")


def builder():
    b = BlockBuilder(16, 1, 0, 0, 0.75)
    b.add(b"key1xxxx", b"v1")
    return b


# Finishing twice / adding after finish refuse, block unchanged.
b = builder()
out = b.finish()
refuses(b.finish, "second finish refused")
check(bytes(b.buffer.data) == out, "second finish appended nothing")
refuses(lambda: b.add(b"key2xxxx", b"v2"), "add after finish refused")
check(bytes(b.buffer.data) == out, "add after finish appended nothing")
# Reset is the reuse path.
b.reset()
b.add(b"key2xxxx", b"v2")
check(struct.unpack("<I", b.finish()[-4:])[0] == 1,
      "reset builder finishes with one restart")

# Restart-array geometry refuses before the trailer is appended.
for bad, label in (([], "empty restarts"),
                   ([5], "nonzero first restart"),
                   ([0, 999], "restart past buffer"),
                   ([0, 4, 2], "restarts out of order"),
                   ([0, True], "bool restart"),
                   ([0, 1.5], "float restart"),
                   ("0", "non-list restarts")):
    b = builder()
    before = bytes(b.buffer.data)
    b.restarts = bad
    refuses(b.finish, label + " refused")
    check(bytes(b.buffer.data) == before and not b.finished,
          label + " refusal appended nothing")

# Reset restores restarts[0] == 0 even when mutated.
b = builder()
b.restarts = [7, 9]
b.reset()
check(b.restarts == [0], "reset restores initial restart")

# Genuine geometry still finishes.
b = builder()
b.add(b"key2xxxx", b"v2")
out = b.finish()
check(struct.unpack("<I", out[-4:])[0] == 1, "genuine finish trailer")

print("%d checks pass" % CHECKS)
