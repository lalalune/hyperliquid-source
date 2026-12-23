src = open("research/work-items/RE-007-node115-dex-registry-subdeployer-owners/verify.py").read()
helpers = src[src.index("elf = ELFFile"):src.index("sys.path.insert(0, str(ROOT")]
pre = ["import bisect, collections, json, re, struct, sys", "from pathlib import Path", "import capstone",
       "from elftools.elf.elffile import ELFFile", "ROOT = Path(\".\")", "NODE = ROOT / \"artifacts/node/115/hl-node\"",
       "TYPES = ROOT / \"research/work-items/RE-001-node115-function-owners/type-owners.tsv\""]
exec(chr(10).join(pre) + chr(10) + helpers)
nm = ["registerAndAssociateNamedOutcomeFromTemplate", "registerStandaloneOutcomeFromTemplate"]
for x in sorted(refs):
    for n in range(3, 17):
        sl = slice_at(x, n)
        if not sl:
            break
        if set(nm) <= set(sl) and names_for(x, n):
            print("  slice %#x x%d -> %s" % (x, n, dict(names_for(x, n))))
