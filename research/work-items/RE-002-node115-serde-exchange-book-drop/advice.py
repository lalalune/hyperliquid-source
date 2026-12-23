"""Emit a compiler experiment, using only symbol names from the local unoptimized IR."""
from pathlib import Path
import re
import subprocess
import sys


def advice(folder):
    names = []
    for path in folder.glob("ex.ex.*.rcgu.no-opt.bc"):
        ir = subprocess.check_output(["llvm-dis", "-o", "-", path]).decode()
        names.extend(re.findall(r"^define [^@]*@([^ (]+)", ir, re.M))
    vector, = [s for s in names if "3vec3Vec" in s and "16UserCloidTracker" in s]
    stack = []
    for part in ("12IndexMapCore", "8IndexMap", "6SeqMap", "12CloidTracker", "4BookNt"):
        symbol, = [s for s in names if part in s and
                   any(x in s for x in ("16UserCloidTracker", "12CloidTracker", "10SpotMarket"))]
        stack.append(symbol)
    rows = []
    for i, caller in enumerate(stack):
        location = " @ ".join(s + ":0" for s in stack[:i+1])
        rows.append(f"hypothesis: '{vector}' will not be inlined into '{caller}' at callsite {location};")
    return "\n".join(rows)


if __name__ == "__main__":
    print(advice(Path(sys.argv[1])))
