"""Regression tests for 0x5d35070 cold release in tools/owner_tail_phases_115.py.

Pinned against node #115:
  - owner.txt: 0x5f10a23..0x5f10b75 (old-entry release -> call 0x5d35070),
    0x5f10b06..0x5f10b16 (temp small release -> call 0x5d35070),
    0x5f10b55 (epilogue tail jmp 0x5d350c0)
  - small_dispose.txt: 0x5f0a2ca..0x5f0a314 (jmp 0x5d35070)
  - 0x5d35070 (_Sp_counted_base::_M_release_last_use_cold):
      0x5d3507b call *0x10(%rax)   # _M_dispose
      0x5d3508a..0x5d35090 / 0x5d350b5  # decrement u32 weak at +0x0c
      0x5d35093 cmp $0x1, %eax; je 0x5d350a0 -> jmp *0x18(%rax)  # _M_destroy
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import owner_tail_phases_115 as m


def test_cold_release_weak_2_disposes_decrements_weak_without_destroy():
    mem = m.Memory()
    ctl = m.Control(mem, mem.alloc(0x48), m.BIG_CONTROL_VTABLE, 0x48, 0x38)
    mem.write_u32(ctl.addr + 0x0C, 2)  # {use=1, weak=2} -> cold path

    outcome = ctl.release()
    assert outcome == "dispatch", f"expected dispatch, got {outcome!r}"
    assert ctl.use == 0, f"expected use=0, got {ctl.use}"
    assert ctl.weak == 1, f"expected weak=1, got {ctl.weak}"
    assert ctl.disposed is True, "expected dispose() to run on cold last-use"
    assert ctl.destroyed is False, "expected destroy() skipped while weak > 1"


def test_cold_release_rereads_weak_after_dispose_and_destroys_on_last_weak():
    mem = m.Memory()
    events = []

    class ReleasingWeakControl(m.Control):
        def dispose(self):
            events.append(("dispose", self.use, self.weak))
            super().dispose()
            # Simulate an inline object holding a weak_ptr to this control block
            # releasing its weak reference during _M_dispose (2 -> 1).
            self.mem.write_u32(self.addr + 0x0C, self.weak - 1)

        def destroy(self):
            events.append(("destroy", self.use, self.weak))
            super().destroy()

    ctl = ReleasingWeakControl(
        mem, mem.alloc(0x48), m.BIG_CONTROL_VTABLE, 0x48, 0x38
    )
    mem.write_u32(ctl.addr + 0x0C, 2)  # {use=1, weak=2}

    outcome = ctl.release()
    assert outcome == "dispatch"
    assert ctl.use == 0
    assert ctl.weak == 0
    assert ctl.disposed is True
    assert ctl.destroyed is True
    assert events == [("dispose", 0, 2), ("destroy", 0, 0)], events


def test_cold_release_weak_0_wraps_u32_without_destroy():
    mem = m.Memory()
    ctl = m.Control(mem, mem.alloc(0x48), m.BIG_CONTROL_VTABLE, 0x48, 0x38)
    mem.write_u32(ctl.addr + 0x0C, 0)  # {use=1, weak=0} -> wraps to 0xFFFFFFFF

    outcome = ctl.release()
    assert outcome == "dispatch"
    assert ctl.use == 0
    assert ctl.weak == 0xFFFFFFFF
    assert ctl.disposed is True
    assert ctl.destroyed is False


def test_install_table_old_control_cold_release():
    mem = m.Memory()
    owner = mem.alloc(m.OWNER_SIZE)
    table = mem.alloc(0x10)
    old = m.Control(mem, mem.alloc(0x20), m.SMALL_CONTROL_VTABLE, 0x20, 0x10)
    mem.write_u32(old.addr + 0x0C, 2)  # {use=1, weak=2}

    _big, _smalls, releases = m.install_table(mem, owner, table, 0, {0: old})
    assert releases == ["dispatch"], releases
    assert old.use == 0
    assert old.weak == 1
    assert old.disposed is True
    assert old.destroyed is False


def main():
    test_cold_release_weak_2_disposes_decrements_weak_without_destroy()
    test_cold_release_rereads_weak_after_dispose_and_destroys_on_last_weak()
    test_cold_release_weak_0_wraps_u32_without_destroy()
    test_install_table_old_control_cold_release()
    print("ALL 4 TESTS PASSED")


if __name__ == "__main__":
    main()
