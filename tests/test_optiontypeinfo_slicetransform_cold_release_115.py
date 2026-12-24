"""Regression tests for 0x5d35070 (_M_release_last_use_cold) in optiontypeinfo_slicetransform_115.py.

Binary ground (research/work-items/RE-001-optiontypeinfo-slicetransform-115/):
- invoker 0x60809e0 calls _M_release 0x5d350c0 at 0x6080a51 (which tail-jumps
  to 0x5d35070 when old_use == 1 and packed != 0x100000001).
- create_host 0x61ca3d0 calls 0x5d35070 directly at 0x61cb0b7 (empty translated
  name release) and at 0x61ca957 (install-replace release of old dest control).
- 0x5d35070 calls _M_dispose (*0x10), then reloads and decrements 32-bit
  weak_count (+0x0c), and calls _M_destroy (*0x18) iff old_weak == 1.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import optiontypeinfo_slicetransform_115 as m


def test_shared_ptr_release_decrements_weak_count():
    events = []
    cb = m.CountedBase(
        use=1,
        weak=2,
        dispose=lambda c: events.append(("dispose", c.use, c.weak)),
        destroy=lambda c: events.append(("destroy", c.use, c.weak)),
    )
    sp = m.SharedPtr("obj", cb)
    sp.release()
    assert sp.obj is None and sp.control is None
    assert cb.use == 0 and cb.weak == 1
    assert cb.disposed is True and cb.destroyed is False
    assert events == [("dispose", 0, 2)]


def test_shared_ptr_release_destroys_when_dispose_drops_last_weak():
    events = []

    def drop_self_weak(c):
        events.append(("dispose", c.use, c.weak))
        c.weak -= 1

    cb = m.CountedBase(
        use=1,
        weak=2,
        dispose=drop_self_weak,
        destroy=lambda c: events.append(("destroy", c.use, c.weak)),
    )
    sp = m.SharedPtr("obj", cb)
    sp.release()
    assert cb.use == 0 and cb.weak == 0
    assert cb.disposed is True and cb.destroyed is True
    assert events == [("dispose", 0, 2), ("destroy", 0, 0)]


def test_create_host_install_replace_runs_cold_release():
    events = []

    def drop_self_weak(c):
        events.append(("dispose", c.use, c.weak))
        c.weak -= 1

    old_cb = m.CountedBase(
        use=1,
        weak=2,
        dispose=drop_self_weak,
        destroy=lambda c: events.append(("destroy", c.use, c.weak)),
    )
    dest = m.SharedPtr("old-obj", old_cb)
    reg = m.Registry()
    reg.buckets.append((m.TYPE_NAME, [(lambda k: True, lambda n, slot, d: (slot.__setitem__("obj", "new-obj") or True))]))
    out = m.Status()
    m.create_host(
        out,
        {},
        b"custom",
        dest,
        lambda cfg, nm, cur: (m.Status(), nm),
        reg,
        lambda st, cfg, o1, o2: st,
    )
    assert out.code == 0
    assert dest.obj == "new-obj"
    assert old_cb.use == 0 and old_cb.weak == 0
    assert old_cb.disposed is True and old_cb.destroyed is True
    assert events == [("dispose", 0, 2), ("destroy", 0, 0)]


def test_zero_weak_wraps_u32_without_destroy():
    cb = m.CountedBase(use=1, weak=0)
    assert cb.release(True) is True
    assert cb.use == 0 and cb.weak == 0xFFFFFFFF
    assert cb.disposed is True and cb.destroyed is False


if __name__ == "__main__":
    test_shared_ptr_release_decrements_weak_count()
    test_shared_ptr_release_destroys_when_dispose_drops_last_weak()
    test_create_host_install_replace_runs_cold_release()
    test_zero_weak_wraps_u32_without_destroy()
    print("ALL 4 TESTS PASSED")
