"""RE-009 slot 15. Compare the pinned visitor arithmetic to Euclidean days."""
from struct import pack

if not __debug__:
    raise SystemExit("Assertions required")


def days(year):
    # ELF VA 0x141b202..0x141b271, excluding additive ordinal.
    cycles = 0 if year > 0 else (((1 - year) * 0x51eb851f) >> 39) + 1
    adjusted = year - 1 + cycles * 400
    assert 0 <= adjusted and adjusted * 1461 < 2**31
    centuries = (adjusted * 0x51eb851f) >> 37
    return ((adjusted * 1461) >> 2) - centuries + (centuries >> 2) - cycles * 146097 - 719163


wrong = 0
for year in range(-262144, 262144):
    y = year - 1
    actual = days(year)
    assert actual == 365*y + y//4 - y//100 + y//400 - 719163
    assert -(2**31) <= actual <= actual + 511 < 2**31
    wrong += actual != 365*y + int(y/4) - int(y/100) + int(y/400) - 719163
assert wrong
print("524288 year terms agree, truncating division mismatches", wrong)
for year, ordinal, seconds, nanos in [
    (1970, 1, 0, 0), (1969, 365, 86399, 999999999), (2000, 60, 7, 123456789),
    (0, 1, 0, 1), (-399, 1, 0, 7), (-262144, 0, 0, 0),
    (262143, 511, 0xffffffff, 0xffffffff),
]:
    raw = pack("<iII", year * 8192 + ordinal * 16, seconds, nanos)
    epoch = (days(year) + ordinal) * 86400 + seconds
    print(15, raw.hex(), epoch, pack("<qI", epoch, nanos).hex())
