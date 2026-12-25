"""Regression tests for slot 0x18 (0x609dc40) branch direction and slot 0x98
unroll depth (0x5d4d490) in tools/delegate_vtable_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import delegate_vtable_115 as m  # noqa: E402

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    assert cond, label


# 1. Slot 0x18 (0x609dc40): mismatch always writes "id" and returns 0;
#    match with flags > 2 forwards to 0x60996a0; null qword delegate returns 0.
check(m.configure_option(2, object(), "foo", "bar") == ("return", 0, "id"),
      "0x609dd01/0x609dde8: mismatch flags=2 returns 0 with 'id'")
check(m.configure_option(3, object(), "foo", "bar") == ("return", 0, "id"),
      "0x609dd01/0x609dde8: mismatch flags=3 returns 0 with 'id'")
check(m.configure_option(2, object(), "foo", "foo") == ("return", 1, None),
      "0x609dd0a: match flags=2 returns 1")
check(m.configure_option(3, object(), "foo", "foo") == ("forward", None, None),
      "0x609dd0a/0x609dd40: match flags=3 forwards to 0x60996a0")
check(m.configure_option(3, 0, "foo", "foo") == ("return", 0, None),
      "0x609dc7b: delegate=0 is null")
check(m.configure_option(3, 1 << 64, "foo", "foo") == ("return", 0, None),
      "0x609dc7b: delegate=1<<64 wraps to null")

# 2. Slot 0x98 unwrap_chain (0x5d4d490): entry 0 is the called wrapper, then
#    8 comparisons (0x5d4d4a2..0x5d4d533) and an unconditional tail-jump to
#    entry 9 (0x5d4d538..0x5d4d53f).
unwrap = m.SLOT98_UNWRAP_SCW
terminal = m.SLOT98_TERMINAL
check(m.unwrap_chain([unwrap] * 9 + [terminal]) == terminal,
      "entry 9 is reached by the unconditional tail-jump")
check(m.unwrap_chain([unwrap] * 10 + [terminal]) == unwrap,
      "entry 10 is not reached; entry 9 is jumped to")

print("%d checks passed" % CHECKS)
