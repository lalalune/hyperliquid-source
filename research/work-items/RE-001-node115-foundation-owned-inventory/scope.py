"""Foundation scope as tools/catalogue.py counts it: with the mapped inventory (before) and with this one (after)."""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import catalogue  # noqa: E402

components = json.loads((ROOT / "research/components.json").read_text())
components = components["components"] if isinstance(components, dict) else components
coverage = catalogue.load_coverage(ROOT, "research/byte-windows.json", components)
after = catalogue.module_code(ROOT, components, coverage)["foundation"]
before = {w["start"]: (w["bytes"], w["relocation_qualified"]) for w in coverage["windows"]
          if w["target"] == "node115" and w["component"] == "foundation" and "dependency" not in w}
registered = {w["start"] for w in coverage["windows"] if w["target"] == "node115"}
mapped = ROOT / "research/work-items/RE-001-node115-foundation-mapped-inventory/inventory.tsv"
with mapped.open(encoding="utf-8", newline="") as stream:
    for row in csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE):
        start = int(row["start_va"], 16)
        if start not in registered:
            before[start] = (int(row["size"]), False)
for name, code in (("before (mapped inventory)", before), ("after (owned inventory)", after)):
    size = sum(n for n, _ in code.values())
    done = sum(n for n, m in code.values() if m)
    print(f"{name}: {len(code)} functions, {size} bytes, {done} matched bytes, {100 * done / size:.1f}%")
print("left scope:", len(set(before) - set(after)), "functions,", sum(before[s][0] for s in set(before) - set(after)), "bytes")
print("joined scope:", len(set(after) - set(before)), "functions,", sum(after[s][0] for s in set(after) - set(before)), "bytes")
