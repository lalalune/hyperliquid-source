"""Shard-store geometry checks for stats_write_side_115.

A store whose arrays no longer cover the indices the slots compute
must refuse before the fallback seed advances, before earlier shards
are zeroed/set, and before the delegate chain is touched.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stats_write_side_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: " + label)


def cpu(apic):
    return (1, apic << 24)


def refuses(fn, exc, label):
    try:
        fn()
    except exc:
        check(True, label)
    except Exception as e:  # noqa: BLE001
        check(False, "%s (wrong %s)" % (label, type(e).__name__))
    else:
        check(False, label + " (accepted)")


# Id past the physical store refuses before seed/lock/delegate.
s = m.StatisticsImpl(shard_bits=3, delegate=m.StatisticsImpl(shard_bits=3))
seed = m.ThreadSeed(1)
refuses(lambda: s.record_histogram(999, 5, cpu=(0, 0), seed=seed),
        IndexError, "hist id past store refused")
check(seed.state == 1, "seed not advanced on hist id refusal")
refuses(lambda: s.set_ticker(999, 7), IndexError,
        "ticker id past store refused")
check(s.lock_acquisitions == 0, "lock not taken on ticker id refusal")
refuses(lambda: s.get_and_reset_ticker(999), IndexError,
        "get-and-reset id past store refused")
# Capacity slots stay physical/writable.
s.set_ticker(178, 11)
check(s.shards[0].tickers[178] == 11, "capacity ticker slot writable")
s.record_histogram(52, 10, cpu=cpu(0))
check(s.shards[0].histograms[52].count == 1,
      "capacity histogram record writable")

# Truncated arrays refuse atomically (no partial zero/set).
s = m.StatisticsImpl(shard_bits=1)
s.shards[0].tickers[7] = 10
s.shards[1].tickers = s.shards[1].tickers[:2]
refuses(lambda: s.get_and_reset_ticker(7), ValueError,
        "truncated tickers refused on get-and-reset")
check(s.shards[0].tickers[7] == 10, "shard 0 not zeroed before refusal")
refuses(lambda: s.set_ticker(7, 42), ValueError,
        "truncated tickers refused on set")
check(s.shards[0].tickers[7] == 10, "shard 0 not set before refusal")

s = m.StatisticsImpl(shard_bits=0)
s.shards[0].tickers[3] = 9
s.shards[0].histograms = s.shards[0].histograms[:2]
refuses(s.reset, ValueError, "truncated histograms refused on reset")
check(s.shards[0].tickers[3] == 9, "reset refusal leaves tickers intact")

# shard_bits widened past the allocated store refuses before the pick;
# the fallback seed does not advance.
s = m.StatisticsImpl(shard_bits=1)
s.shard_bits = 3
seed = m.ThreadSeed(1)
refuses(lambda: s.record_tick(1, 1, cpu=(0, 0), seed=seed),
        ValueError, "widened shard_bits refused")
check(seed.state == 1, "seed not advanced on widened-bits refusal")
# Literal mutated-bits arms inside the store still work.
s = m.StatisticsImpl(shard_bits=2)
s.shard_bits = 32  # & 31 shift mask picks shard 0
s.record_tick(1, 5, cpu=cpu(3))
check(s.shards[0].tickers[1] == 5, "masked shift still picks shard 0")

# Empty store and malformed delegate chain refuse before local write.
s = m.StatisticsImpl(shard_bits=0)
s.shards = []
refuses(lambda: s.set_ticker(1, 1), ValueError, "empty store refused")
leaf = m.StatisticsImpl(shard_bits=0)
leaf.shards[0].tickers = leaf.shards[0].tickers[:2]
top = m.StatisticsImpl(shard_bits=0, delegate=leaf)
refuses(lambda: top.record_tick(1, 5, cpu=cpu(0)), ValueError,
        "malformed delegate store refused")
check(top.shards[0].tickers[1] == 0, "local write not landed first")
# A gated-off delegate is never reached, malformed store or not.
leaf.enabled = 0
top.record_tick(1, 5, cpu=cpu(0))
check(top.shards[0].tickers[1] == 5, "gated delegate does not block")

print("%d checks pass" % CHECKS)
