"""Exercise the proposed 55e6c914e8 registry view without changing any registered files."""
from collections import Counter
from copy import copy, deepcopy
import csv
import json
from pathlib import Path

review = Path(__file__).resolve().parent
import metadata, placement, repacked, verify
from scope import ROOT, load_registry, scope, sha
from frames import elf, compile_frame

image = elf.load_target()
objects, _, _ = verify.compiler(scope(), None, Counter())
compiled = {a: compile_frame(r) for a, r in objects.items()}
positions = placement.reconstruct(image, compiled, Counter())
placement.index(image, positions, Counter())
frozen = (review / "data-scope.tsv").read_text()
data_registry = load_registry(ROOT, "research/data-windows.json")
all_rows = load_registry(ROOT).get("data_windows", []) + data_registry["data_windows"]
regions = metadata.ranges(compiled, positions, image)
rows = [r for r in all_rows if r["target"] == "node115" and r["section"] in metadata.SECTIONS
        and (r["component"] == "storage" or regions.intersection(range(r["address"], r["address"] + r["size"])))]
pins = data_registry["evidence_sha256"]
del all_rows, data_registry
notes = json.loads((ROOT / repacked.WAVE).read_bytes())
control = Counter()


def trial(table=rows, digests=pins, target=image):
    # Inject mutations into a projected copy after the authoritative registry load.
    metadata.load_registry = lambda *_: dict(data_windows=table, evidence_sha256=digests)
    got = metadata.live_check({}, target, compiled, positions, (review / "records.json").read_bytes())
    if got != table:
        raise AssertionError("the returned live registry changed")


def reject(label, fn, *args):
    try:
        fn(*args)
    except (ValueError, KeyError):
        control[label] += 1
    else:
        raise AssertionError("unexpected acceptance " + label)


trial()
print("PASS preserved all", len(rows), "applicable registrations")
for name in repacked.FROZEN:
    path = repacked.W6 + name
    body = (ROOT / path).read_bytes()
    old, runs = repacked.historical(path, body)
    print(name, len(body), "to", len(old), "in", len(runs), "runs", sha(old))
    for _, position, _ in runs:
        reject("W6 first byte of projection run", repacked.historical, path,
               body[:position] + bytes([body[position] ^ 1]) + body[position + 1:])
    repacked.historical.cache_clear()

view = copy(image)
view.data = bytearray(image.data)
keys = {r["id"]: r for r in rows}
for note in notes:
    r = keys[note["kept"]]
    reject("retained row removed", trial, [q for q in rows if q != r])
    reject("retained row duplicated", trial, rows + [r])
    changed = deepcopy(r)
    changed["source"]["offset"] += 1
    reject("retained offset", trial, [q if q != r else changed for q in rows])
    reject("duplicate former row", trial, rows + [note["corroboration"]])
    where = view._offset(r["section"], r["address"])
    for off in range(note["kept_size"] - 1, note["size"]):
        view.data[where + off] ^= 1
        label = "last semantic byte" if off < note["kept_size"] else "alignment beyond retained extent"
        reject(label, repacked.retained, rows, pins, view, compiled, positions)
        view.data[where + off] ^= 1

for path in {r["source"]["path"] for r in rows if r["source"]["path"].startswith(repacked.W6)}:
    reject("changed W6 pin", trial, rows, dict(pins, **{path: "0" * 64}))

for stem in ("unwind-review", "unwind-tail"):
    props = [r for r in rows if stem in r["source"]["path"]]
    for r in (props[0], props[-1]):
        reject(stem + " row missing", trial, [q for q in rows if q != r])
        corrupted = deepcopy(r)
        corrupted["source"]["body_sha256"] = "0" * 64
        reject(stem + " digest changed", trial, [q if q != r else corrupted for q in rows])

original = {r["id"]: r for r in csv.DictReader(frozen.splitlines(), delimiter="\t")}
shifted = [r for r in rows if r["id"] in original and r["source"]["path"].startswith(repacked.W6)]
if len(shifted) != 98:
    raise AssertionError("shifted records")
for row in shifted:
    incorrect = deepcopy(row)
    incorrect["source"]["offset"] = int(original[row["id"]]["offset"])
    reject("old offset incorrectly retained", trial, [q if q != row else incorrect for q in rows])
print("Rejected", sum(control.values()), "mutations")
for key, n in sorted(control.items()):
    print(n, key)
