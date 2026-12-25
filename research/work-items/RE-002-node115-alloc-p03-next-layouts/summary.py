"""Print the README table and the totals from records.json. Static; run from the repository root."""
import collections
import json
from pathlib import Path

import register

HERE = Path(__file__).resolve().parent
report = json.loads((HERE / "records.json").read_text())
rows = collections.defaultdict(lambda: [0, 0, 0, set()])
for r in report["records"]:
    if r["start"] in register.ELSEWHERE:
        continue
    f = report["functions"][r["function"]]
    crate, label = register.attribution(f)
    name = label.split(") ", 1)[-1].split(" for a row layout")[0]
    size = r["end"] - r["start"]
    row = rows[(crate or "foundation", name)]
    row[0] += 1
    row[1] += size
    row[2] += size - 4 * len(r["relocations"])
    row[3].add(r["function"])
print("| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |")
print("| --- | --- | ---: | ---: | ---: | ---: |")
for (crate, name), (n, size, plain, bodies) in sorted(rows.items(), key=lambda x: (x[0][0], -x[1][1])):
    print("| %s | `%s` | %d | %d | %s | %s |" % (crate, name, len(bodies), n, format(size, ","), format(plain, ",")))
total = [sum(v[i] for v in rows.values()) for i in range(3)]
print("| Total | | %d | %d | %s | %s |" % (len(report["functions"]), total[0], format(total[1], ","), format(total[2], ",")))
