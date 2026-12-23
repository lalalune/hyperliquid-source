"""Print the size of every rmp any_num body over a private quantity visitor in a harness build.

    python3 -B research/work-items/RE-004-node115-priv-qty-any-num/sizes.py OBJDIR
"""
import glob, sys
sys.path.insert(0, "research/work-items/RE-008-alt-state-decoders")
import census

fs = []
for p in sorted(glob.glob(sys.argv[1] + "/*.o")):
    fs += census.Obj(p).funcs
for f, d in sorted(zip(fs, census.demangle([f[0] for f in fs])), key=lambda x: x[1]):
    if "decode::any_num::" in d and "Priv as serde_core" in d:
        print(len(f[1]), d.split("ReadRefReader")[1][7:])
