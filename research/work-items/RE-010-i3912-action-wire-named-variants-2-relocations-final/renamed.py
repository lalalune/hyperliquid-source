#!/usr/bin/env python3
"""The tools of RE-010-i3912-action-wire-named-variants-relocations-final on the 25 windows of this packet.

renamed.py names OUT                          copy the probes with the names of that packet and two more type names (perp.rs)
renamed.py extract OBJECTS PROBE BUILD OUT    take the bodies of windows.json out of a build
renamed.py join OUT                           bodies.bin and bodies.json
"""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
FIRST = ROOT / "research/work-items/RE-010-i3912-action-wire-named-variants-relocations-final"
TYPES = {"StarOperation": "Hip3StarOperation", "StarAction": "Hip3StarProxyOperation"}


def load(name):
    spec = importlib.util.spec_from_file_location("first_" + name, FIRST / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.HERE = HERE
    return module


def names(out):
    subprocess.run([sys.executable, "-B", str(FIRST / "names.py"), out], check=True)
    for probe in ("operations", "requests"):
        path = Path(out) / probe / "src/perp.rs"
        text = path.read_text()
        for was, name in TYPES.items():
            text, count = re.subn(r"\b%s\b" % was, name, text)
            assert count == 2, (probe, was, count)
        path.write_text(text)


if __name__ == "__main__":
    if sys.argv[1] == "names":
        names(sys.argv[2])
    else:
        extract = load("extract")
        extract.WINDOWS = json.loads((HERE / "windows.json").read_text())
        extract.join(sys.argv[2]) if sys.argv[1] == "join" else extract.run(*sys.argv[2:])
