"""Independent, deterministic report oracle. Inputs are synthetic and finite."""
from itertools import product
import json

SIZES = (0, 1, 2, 3, 7, 8, 10, 11, 12, 13, 24, 32, 63, 64, 127, 128, 137, 255, 256)
TIMES = ("1970-01-01T00:00:00", "2024-02-29T07:08:09.010203",
         "2016-12-31T23:59:60.999999999", "+10000-01-01T00:00:00.000000001")
NAMES = ("", "A/B", "Δ尾🦀", "q\"\\\n\t\0", "a"*129, "".join(map(chr, range(32))))
VALUES = (0.0, -0.0, 0.125, -12.5, 1e-12, -2.5e-11, 1.25e-10,
          0.123456789123, 9999.5, -17.625, 1024.0001)


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def amount(i):
    value = format(VALUES[i % len(VALUES)], ".10f").rstrip("0")
    if value == "-0.":
        value = "0."
    return value + "0" if value.endswith(".") else value


def position(i):
    leverage = dict(type="cross" if i % 2 == 0 else "isolated",
                    value=(0, 1, 42, 2**32-1)[i % 4])
    if i % 2:
        leverage["rawUsd"] = amount(i+1)
    detail = dict(coin=NAMES[i % len(NAMES)], szi=amount(i), leverage=leverage,
                  entryPx=amount(i+2) if i % 3 else None, positionValue=amount(i+3),
                  unrealizedPnl=amount(i+4), returnOnEquity=amount(i+5),
                  liquidationPx=amount(i+6) if i % 4 else None, marginUsed=amount(i+7),
                  maxLeverage=i % 256,
                  cumFunding=dict(allTime=amount(i+8), sinceOpen=amount(i+9), sinceChange=amount(i+10)))
    return dict(type="oneWay", position=detail)


def margin(i):
    return dict(accountValue=amount(i), totalNtlPos=amount(i+1), totalRawUsd=amount(i+2),
                totalMarginUsed=amount(i+3))


def pair(i):
    addr = bytes([i])*20 if i in (0, 255) else bytes((i+17*k) % 256 for k in range(20))
    state = dict(marginSummary=margin(i), crossMarginSummary=margin(i+4),
                 crossMaintenanceMarginUsed=amount(i+8), withdrawable=amount(i+9),
                 assetPositions=[position(i+k) for k in range(i % 4)],
                 time=i*0x0101010101010101)
    return ["0x"+addr.hex(), state]


def fixture():
    accounts = [pair(i) for i in range(256)]
    states = [p[1] for p in accounts]
    changes = [dict(Diff=p) for p in accounts]
    records = [[TIMES[0], []]]
    for i, single in enumerate(changes):
        records.append([TIMES[i % 4], [single]])
    records.append([TIMES[1], [changes[i] for i in (255, 1, 1, 0)]])
    records.append([TIMES[2], changes])
    snapshots = []
    for i, n in enumerate(SIZES):
        snapshot = dict(Snapshot=accounts[:n])
        snapshots.append([TIMES[i % 4], [snapshot]])
        snapshots.append([TIMES[(i+1) % 4], [changes[255], snapshot, changes[0]]])
        snapshots.append([TIMES[(i+2) % 4], [snapshot, changes[1], snapshot]])
    patterns = []
    for n in range(5):
        for bits, order in enumerate(product((dict(Snapshot=accounts[:2]), changes[3]), repeat=n)):
            patterns.append([TIMES[(n+bits) % 4], list(order)])
    return {name: b"".join(encode(x)+b"\n" for x in rows) for name, rows in
            (("states", states), ("diffs", records), ("snapshots", snapshots),
             ("patterns", patterns))}
