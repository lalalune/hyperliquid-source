"""Reuse the physical crate's two clean object builds and placement checks."""
import contextlib
import io
import json
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    result = runpy.run_path(str(here.parent/"address-reserve-i3918/replay.py"))
r = result["r"]
raw = result["raw"]
assert log.getvalue().count(raw.hex()) == 2
print(json.dumps({
    "node115_sha256": r.pin, "component": "evm", "dependency": "hashbrown",
    "label": "transient address_entry", "va": hex(result["base"]),
    "size": len(raw), "offset": 0, "source_sha256": r.digest(raw),
    "rust_source_sha256": r.digest((r.S/"lib.rs").read_bytes()),
    "raw_hex": raw.hex(), "raw_equal": len(raw)-len(result["diff"]),
    "raw_differences": result["diff"], "placed_equal": len(raw),
    "placed_sha256": r.digest(result["place"](raw)),
    "relocations": [{"offset": i, "symbol": name, "got": hex(slot),
                     "destination": hex(dest), "type": "GOTPCREL", "addend": -4}
                    for i,name,slot,dest in result["fields"]],
    "local_reserve_unmatched": int(result["reserve"].split()[1],16)
},indent=2))
