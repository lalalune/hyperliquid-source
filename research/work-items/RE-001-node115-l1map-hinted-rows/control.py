#!/usr/bin/env python3
"""Negative control: how many of this packet windows does another harness build reproduce?

python3 control.py OBJDIR   (OBJDIR = release/deps of a build made with -C save-temps)
A window counts when some function of the build equals the target outside its relocation fields and passes the census operand check.
"""
import importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
doc = json.loads((HERE / "census.json").read_text())
t = census.Target()
found = census.candidates(t, sys.argv[1], doc["crate"])
hit = [w for w in doc["windows"] if any(not census.operand_check(t, o, f, w["start"])[1] for o, f in found.get(w["start"], ()))]
print("reproduced", len(hit), "of", len(doc["windows"]), "windows,", sum(w["end"] - w["start"] for w in hit), "of", doc["bytes_total"], "bytes")
for w in hit:
    print("  ", hex(w["start"]), w["symbol"][:120])
