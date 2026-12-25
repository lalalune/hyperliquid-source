"""Follow both calls of the matched directory wrapper in this same link."""
from pathlib import Path
import runpy

wrapper = Path(__file__).resolve().parent.parent / "home-error-wrapper"
data = runpy.run_path(str(wrapper / "compare.py"))
assert data["drop"] == data["cleanup"]
edges = {k: (0x64df4a0, 0x635de30) for k in (107, 134, 181, 197)}
edges[205] = (0x63f0a50, None)
print("RE-009 #3910 additional comparison after wrapper-only report")
calls = data["compare"](data["drop"], 0x150c590, edges)
assert len(set(calls[:4])) == 1
assert data["symbols"][calls[0]][1] == "_rjem_sdallocx"
print("both cleanup paths ->", data["symbols"][calls[0]], "target slot -> 0x635de30")
