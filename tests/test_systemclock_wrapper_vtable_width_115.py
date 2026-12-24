"""Regression tests for native width semantics in tools/systemclock_wrapper_vtable_115.py."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import systemclock_wrapper_vtable_115 as mod


def main():
    checks = 0

    # 1. AreEquivalent compares 0x2c(%rsi) as an unsigned byte (cmpb $0x1 / cmpb $0x2)
    a = mod.SystemClockWrapper(mod.PosixClock())
    b = mod.EmulatedSystemClock(mod.PosixClock())
    a.config_flag = -1  # low byte 0xFF > 2, must NOT take <= 1 fast-true path
    assert a.call_slot(3, b) == (0, "id")
    a.config_flag = 0x100  # low byte 0x00 <= 1, must take <= 1 fast-true path
    assert a.call_slot(3, b) == (1, "")
    checks += 2

    # 2. EmulatedSystemClock::NowMicros / NowNanos wrap at 64 bits and read frozen as 1 byte
    leaf = mod.PosixClock(now_micros=mod.MASK64 - 5, now_nanos=mod.MASK64 - 500)
    emu = mod.EmulatedSystemClock(leaf)
    emu.emulated_offset = 10
    assert emu.call_slot(19) == 4
    assert emu.call_slot(20) == 9499
    emu.frozen = 0x100  # low byte 0 -> not frozen, delegates to leaf
    assert emu.call_slot(19) == 4
    checks += 3

    # 3. EmulatedSystemClock::SleepForMicroseconds wraps +0x40 as signed 64-bit
    emu2 = mod.EmulatedSystemClock(mod.PosixClock())
    emu2.sleep_advances = True
    emu2.emulated_offset = (1 << 63) - 2
    emu2.call_slot(23, 5)
    assert emu2.emulated_offset == -(1 << 63) + 3
    checks += 1

    # 4. EmulatedSystemClock::GetCurrentTime wraps base + delta_sec as signed 64-bit
    emu3 = mod.EmulatedSystemClock(mod.PosixClock(), base_epoch_seconds=(1 << 63) - 1)
    emu3.frozen = True
    emu3.emulated_offset = 2_000_000
    assert emu3.call_slot(24) == -(1 << 63) + 1
    checks += 1

    print("all %d width checks passed" % checks)


if __name__ == "__main__":
    main()
