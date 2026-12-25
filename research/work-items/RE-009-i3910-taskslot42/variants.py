"""Project the saved set_stage family and the disjoint Cell in each range build."""
from pathlib import Path
import sys
from extract import SET_STAGE, check, encode, grab, only, sections, sha, target


def variations(folder):
    result = {}
    for alias in ("l1","l2","l16","m1"):
        objects = list(sections(folder/alias, "*rangecrate*.o"))
        rows = [(o,f,j) for o,f in objects for ns,j,_,n in o.functions()
                if n == 351 and "9set_stage" in ns[0] and sha(o.section(j)) == SET_STAGE and
                "rangecrate..spawn.." in o.symbol(o.relocations(j)[284][1])]
        o,f,j = only(rows, alias+" set_stage")
        cell = only((k for ns,k,x,n in o.functions() if n == 266 and "..core..Cell" in ns[0] and
                     "rangecrate..spawn.." in ns[0]), alias+" same-unit Cell")
        idx = dict(cell=cell, set_stage=j, stage=target(o,j,284), core_stage=target(o,cell,180))
        check(len(set(idx.values())) == 4 and all(idx.values()), "complete local drop symbols")
        result[alias] = {name:grab(o,f,k) for name,k in idx.items()}
    return result


if __name__ == "__main__":
    sys.stdout.buffer.write(encode(variations(Path(sys.argv[1]))))
