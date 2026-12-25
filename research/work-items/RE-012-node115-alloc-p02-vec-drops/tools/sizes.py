"""sizes.py OBJECT... : print size and demangled name of every function in compiled objects (negative controls)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from relnode import ROOT
from relobj import members, demangle
for p in sys.argv[1:]:
    for ob in members(p):
        for k, nm, body, rels in ob.funcs():
            print(len(body), demangle(nm)[:150])
