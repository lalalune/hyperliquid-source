"""Print the census.json lower-bound breakdown by source packet (top 25) and by component."""
import json
from pathlib import Path

s = json.loads((Path(__file__).resolve().parent / "census.json").read_text())["summary"]
for k, v in sorted(s["lower_bound_by_source_packet"].items(), key=lambda kv: kv[1][1], reverse=True)[:25]:
    print("source", k, v)
for k, v in sorted(s["lower_bound_by_component"].items(), key=lambda kv: kv[1][1], reverse=True):
    print("component", k, v)
