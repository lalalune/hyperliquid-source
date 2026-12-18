"""Only fixture generators and rules are used. No execution or interpretation of target code."""
import collections
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "tools")
import risk_position_update115 as ref

BASE = Path("research/work-items/RE-007-position-update-115")
REPORT = dict(balance=ref.LOC_A, change=ref.LOC_SIZE, position=ref.LOC_S, notional=ref.LOC_SUB)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def cases(binary):
    rows = {}
    for group in ["named", "grid", "vector"]:
        with (BASE / f"outcomes-{group}.tsv").open() as stream:
            for r in csv.DictReader(stream, delimiter="\t"):
                rows[r['case']] = r
    inputs = [*ref.named_cases(), *ref.grid_cases(), *ref.vector_cases(9000)]
    check(len(inputs) == 10144 and len(rows) == 1405, "fixtures")
    data = "".join(" ".join(map(str, c.args)) + "\n" for c in inputs)
    output = subprocess.run([binary], text=True, input=data, capture_output=True, check=True).stdout
    count, events, archived = (collections.Counter() for _ in range(3))
    for c, line in zip(inputs, output.splitlines(), strict=True):
        kind, cash, record, trace = line.split("|")
        count[kind] += 1
        reports = tuple(REPORT[x] for x in trace.split(",") if x)
        events.update(reports)
        # Compare the exceptional class and before-panic state. Location and
        # panic payload are NOT supplied by Rust. Check the target data separately.
        outcome = {"div-zero": "fault", "conversion": "panic"}.get(kind, kind)
        got = (outcome, None if cash == "None" else int(cash), tuple(map(int, record.split(","))), reports)
        expected = ref.spec_run(c)
        check(got == expected[:4], (c.name, got, expected))
        if c.name in rows:
            r = rows.pop(c.name)
            archived[kind] += 1
            check(tuple(int(r[x]) for x in ("price", "delta", "balance", "mode", "divisor", "acc", "size"))
                  == c.args[9:12] + c.args[:4], c.name)
            check(tuple(r[x] for x in ("kind", "r9", "digest", "events")) ==
                  ref.digest_of((*got, expected[4])), "stored " + c.name)
    check(not rows, "unused samples")
    prior = json.loads((BASE / "evidence.json").read_text())
    check(prior["sha256"] == ref.SHA256 and {hex(k): events[k] for k in ref.LOCATIONS} ==
          prior["location_reports"], "report counts")
    check(count == dict(ok=6861, err=3214, **{"div-zero": 68}, conversion=1), "counts")
    print("cases", len(inputs), dict(count), "stored samples", dict(archived))
    print("ordered reports", {hex(k): v for k, v in sorted(events.items())})
    print("fixture input/output SHA256", *(hashlib.sha256(x.encode()).hexdigest() for x in (data, output)))
    return dict(count=count, archived=archived, reports=events)


if __name__ == "__main__":
    cases(sys.argv[1])
