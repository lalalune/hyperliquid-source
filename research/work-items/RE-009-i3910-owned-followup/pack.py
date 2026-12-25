"""Select a whole caller from one link. Keep full control records separately."""
from pathlib import Path
import json


def write(path, rows):
    Path(path).write_text(json.dumps(rows, sort_keys=True, indent=2) + '\n')


def read(name, label="records"):
    rows = json.loads((Path(name) / (label + ".json")).read_text())
    for row in rows:
        row["harness"] = "owned-followup-" + name
    return rows


write("records.json", read("chosen"))
write("drops.json", read("chosen", "drop"))
write("controls.json", {n: read(n) for n in ("together", "hub", "metadata", "graph")})
