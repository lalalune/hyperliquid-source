"""Print the census.json lower-bound breakdown by source packet (top 25) and by component."""
import json
from pathlib import Path

s = json.loads((Path(__file__).resolve().parent / "census.json").read_text())["summary"]
for k, v in sorted(s["lower_bound_by_source_packet"].items(), key=lambda kv: kv[1][1], reverse=True)[:25]:
    print("source", k, v)
reg = s.get("registered_by_component", dict())
for k, v in sorted(s["lower_bound_by_component"].items(), key=lambda kv: kv[1][1], reverse=True):
    tot = reg.get(k, [0, 0])[1]
    print("component", k, v, "of registered", tot, "B (%.1f%%)" % (100.0 * v[1] / tot if tot else 0.0))
