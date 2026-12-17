"""UTC and local differential against the real Chrono public clock converter.

A process environment selects the generated TZif v3 data. The zone input
paths and payloads belong to a temporary test directory, not the host zone
database. Neither executable is the target binary.
"""
import calendar
from datetime import date, datetime, timedelta, timezone
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

FIXTURES = [
    ("EST5EDT,M3.2.0,M11.1.0", -18000, -14400, ("M", 3, 2, 0, 7200), ("M", 11, 1, 0, 7200)),
    ("AAA-10BBB-11,M10.1.0/2,M4.1.0/3", 36000, 39600,
     ("M", 10, 1, 0, 7200), ("M", 4, 1, 0, 10800)),
    ("AAA5BBB4,J60/-2,J365/26", -18000, -14400, ("J", 60, -7200), ("J", 365, 93600)),
    ("AAA-5BBB-6,J1/0,J240/2", 18000, 21600, ("J", 1, 0), ("J", 240, 7200)),
    ("AAA5BBB4,59/1,300/1", -18000, -14400, ("N", 59, 3600), ("N", 300, 3600)),
    ("AAA5BBB4,M2.5.0/1,M11.5.0/2", -18000, -14400,
     ("M", 2, 5, 0, 3600), ("M", 11, 5, 0, 7200)),
    ("AAA-10BBB-9:30,M10.1.0/-1,M4.1.0/27", 36000, 34200,
     ("M", 10, 1, 0, -3600), ("M", 4, 1, 0, 97200)),
    ("AAA5BBB6,J30/2,J250/2", -18000, -21600, ("J", 30, 7200), ("J", 250, 7200)),
    ("AAA5BBB5,J30/2,J250/2", -18000, -18000, ("J", 30, 7200), ("J", 250, 7200)),
    ("AAA5BBB4,365/1,J60/2", -18000, -14400, ("N", 365, 3600), ("J", 60, 7200)),
    ("AAA5BBB4,M3.2.0,M3.4.0", -18000, -14400, ("M", 3, 2, 0, 7200), ("M", 3, 4, 0, 7200)),
    ("AAA5BBB4,M3.4.0,M3.2.0", -18000, -14400, ("M", 3, 4, 0, 7200), ("M", 3, 2, 0, 7200)),
    ("AAA5BBB4,J60/0,J60/1", -18000, -14400, ("J", 60, 0), ("J", 60, 3600)),

]


def tzif(trailer):
    # Identical 32-bit and 64-bit blocks: zero transitions, one UTC type.
    # The v3 trailer supplies all recurrence instead of a real zone database.
    block = struct.pack(">4sc15x6I", b"TZif", b"3", 0, 0, 0, 0, 1, 4)
    block += struct.pack(">iBB4s", 0, 0, 0, b"UTC\0")
    return block * 2 + b"\n" + trailer.encode("ascii") + b"\n"


def rule_midnight(year, rule):
    kind, *args, _ = rule
    if kind == "M":
        month, week, weekday = args
        days = [d for d in range(1, calendar.monthrange(year, month)[1] + 1)
                if (date(year, month, d).weekday() + 1) % 7 == weekday]
        return date(year, month, days[min(week, len(days)) - 1])
    (ordinal,) = args
    if kind == "J":
        other = date(2001, 1, 1) + timedelta(days=ordinal - 1)
        return date(year, other.month, other.day)
    return date(year, 1, 1) + timedelta(days=ordinal)


def stamp(day):
    return (day - EPOCH.date()).days * 86400


def evaluate(probe, candidate, zone_path):
    counts = {"utc": 0, "local": 0}
    for zone, std, dst, start, end in FIXTURES:
        zone_path.write_bytes(tzif(zone))
        env = {**os.environ, "TZ": str(zone_path)}
        times = {"utc": set(), "local": set()}
        for year in range(1899, 2109):
            for ts in (stamp(date(year, 1, 1)), stamp(date(year, 7, 1))):
                for values in times.values():
                    values.add(ts)
            for rule, before, after in ((start, std, dst), (end, dst, std)):
                wall = stamp(rule_midnight(year, rule)) + rule[-1]
                for delta in (-1, 0, 1):
                    times["utc"].add(wall - before + delta)
                    times["local"].add(wall + delta)
                    times["local"].add(wall + after - before + delta)
        for mode, values in times.items():
            inputs = sorted(values)
            payload = "".join(f"{t}\n" for t in inputs)
            expected = sp.check_output([probe, mode], env=env, input=payload, text=True).splitlines()
            actual = sp.check_output([candidate, mode, str(std), str(dst),
                                      ",".join(map(str, start)), ",".join(map(str, end))],
                                     input=payload, text=True).splitlines()
            diffs = [(t, a, r) for t, a, r in zip(inputs, actual, expected, strict=True) if a != r]
            if diffs:
                raise AssertionError((zone, mode, len(diffs), diffs[:10]))
            assert "0" not in expected and "one 0" not in expected, f"{zone}: unexpected fallback to host zone"
            counts[mode] += len(inputs)
    print(f"Matched {counts['utc']} UTC offsets and {counts['local']} local classifications against Chrono 0.4.38.")


def main():
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        sp.run(["cargo", "build", "--offline", "--locked", "--manifest-path",
                HERE / "reference/Cargo.toml", "--target-dir", tmp / "target"], check=True)
        dep = tmp / "libnode115_daycount_date.rlib"
        sp.run(["rustc", "--edition", "2024", "--crate-type", "rlib", "--crate-name",
                "node115_daycount_date", ROOT / "src/node115-daycount-date/src/lib.rs", "-o", dep], check=True)
        target = tmp / "candidate"
        sp.run(["rustc", "--edition", "2024", HERE / "reconstruction_probe.rs",
                "--extern", f"node115_daycount_date={dep}", "-o", target], check=True)
        evaluate(tmp / "target/debug/posix-chrono-reference", target, tmp / "zone.tzif")


if __name__ == "__main__":
    main()
