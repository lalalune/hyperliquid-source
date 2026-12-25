"""Regression tests for native operand-width semantics in tools/statisticsimpl_vtable_115.py."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import statisticsimpl_vtable_115 as mod


def main():
    checks = 0

    # 1. bucket_index compares unsigned 64-bit (hist_bucket_index.txt 0x606afb8..0x606afdd)
    assert mod.bucket_index(-1) == mod.BUCKET_COUNT - 1
    assert mod.bucket_index(1 << 64) == 0
    assert mod.bucket_index((1 << 64) + 1) == 0
    checks += 3

    # 2. cpu_shard_pick tests 32-bit %eax (cpu_shard_pick.txt 0x60d5cde..0x60d5ce0)
    assert mod.cpu_shard_pick(1 << 32, 0x05000000) == -1
    assert mod.cpu_shard_pick((1 << 32) | 1, 0x05000000) == 5
    checks += 2

    # 3. HistogramRecord.merge compares min/max as unsigned 64-bit
    a = mod.HistogramRecord()
    b = mod.HistogramRecord()
    a.minimum = 100
    a.maximum = 500
    b.minimum = -1  # 0xffffffffffffffff > 100
    b.maximum = -1  # 0xffffffffffffffff > 500
    a.merge(b)
    assert a.minimum == 100
    assert a.maximum == mod.MASK64
    checks += 2

    # 4. get_stats_level reads the low byte at +0x20 (movzbl)
    st = mod.StatisticsImpl(shard_bits=1, enabled=0x103)
    assert st.get_stats_level() == 3
    st.enabled = 0x100
    assert st.get_stats_level() == 0
    checks += 2

    print("all %d width checks passed" % checks)


if __name__ == "__main__":
    main()
