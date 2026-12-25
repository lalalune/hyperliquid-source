"""List each relocation of records.json: rebuilt symbol (demangled), the #115 destination and the label of the registered window
that starts there (or none). Read-only; prints a table for offline.log."""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

reg = byte_progress.load_registry(ROOT)
windows = reg["windows"] if isinstance(reg, dict) else reg
start = dict((w["start"], w.get("label", "")) for w in windows if w.get("target") == "node115")
doc = json.loads((HERE / "records.json").read_text())
for r in doc["records"]:
    for f in r["relocations"]:
        name = subprocess.run(["c++filt"], input=f["symbol"], capture_output=True, text=True).stdout.strip()
        dest = int(f["target_destination"], 16)
        print(hex(f["offset"]), f["type"], f["target_destination"], name[:90], "|", start.get(dest, "(no window starts here)")[:80])
