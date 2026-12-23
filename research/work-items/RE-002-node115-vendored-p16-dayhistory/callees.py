#!/usr/bin/env python3
"""callees.py DIRS: for each masked field of 0x3c46f60, print the harness symbol it names and the #115 destination.

The destination label is the registered window starting there (or "-"). Reads the target and the rebuilt objects only.
"""
import hashlib, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census
base = census.base
doc = json.loads((HERE / "census.json").read_text())
t = base.Target()
reg = base.byte_progress.load_registry(base.ROOT)
labels = {w["start"]: w.get("label", "")[:90] for w in reg["windows"] if w["target"] == "node115"}
for w in doc["windows"]:
    fn = next(fn for o in census.objects(sys.argv[1], doc["crate"]) for fn in base.Obj(o).funcs
              if hashlib.sha256(fn[1]).hexdigest() == w["body_sha256"])
    names = base.demangle([s.name for _, _, s, _ in fn[2]])
    for (off, kind, sym, addend), name in zip(fn[2], names):
        dest = w["start"] + off + 4 + struct.unpack("<i", t.read(w["start"] + off, 4))[0] + (-4 - addend)
        what = labels.get(dest, "-") if dest in t.fde else repr(t.read(dest, 4))
        print(f"+0x{off:03x} {name[:110] or sym.name[:60]} -> 0x{dest:x} {what}")
