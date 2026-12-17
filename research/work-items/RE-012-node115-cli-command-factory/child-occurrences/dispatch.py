"""Join the option value loop's call slot to factory records."""
import json
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "validator-reason"))
from check import fde, img, span

fde(0x164df60)
span(0x16510cd, 0x16510f8)
span(0x1651144, 0x165115f)
slot = span(0x1651548, 0x1651588)[-1]
assert slot == 40
count = 0
for item in json.loads((here.parent / "records.json").read_text())["validators"]:
    for binding in item["bindings"]:
        vt = int(binding["vtable"], 16)
        target = img.relative[vt+slot]
        assert target == int(binding["methods"][2]["target"], 16)
        assert img.relative[vt+24] != target
        print(item["command"], item["argument"], hex(vt+slot), "->", hex(target))
        count += 1
assert count == 20
