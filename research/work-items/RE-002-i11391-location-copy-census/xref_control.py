#!/usr/bin/env python3
"""Do functions only reference panic Locations of their own object? (harness control)

    python3 xref_control.py [--write] ROOT=UNITS ...

An upper bound on codegen units would need records proven to share one object. A
candidate rule: a function and every Location it references lie in one object. This
control tests that rule on the post-ThinLTO objects of a cgu_build.sh / pair_build.sh
build root (requests harness, thin LTO). A Location constant is a .data.rel.ro* section
of 24 bytes whose first word has an R_X86_64_64 relocation. For every relocation from a
.text* section to a symbol it counts whether the Location is defined in the same object
or (an undefined symbol) in another object, where ThinLTO promoted it to a global.
Nothing is executed.
"""
import glob
import json
import os
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def scan(path):
    with open(path, "rb") as fh:
        e = ELFFile(fh)
        secs = list(e.iter_sections())
        st = e.get_section_by_name(".symtab")
        loc = set()
        for rs in secs:
            if rs.header.sh_type != "SHT_RELA":
                continue
            t = secs[rs.header.sh_info]
            if t.name.startswith(".data.rel.ro") and t.header.sh_size == 24 and any(
                    r["r_offset"] == 0 and r["r_info_type"] == 1 for r in rs.iter_relocations()):
                loc.add(rs.header.sh_info)
        defined = {s.name for s in st.iter_symbols() if isinstance(s["st_shndx"], int) and s["st_shndx"] in loc
                   and s["st_info"]["bind"] != "STB_LOCAL"}
        same, undef = 0, []
        for rs in secs:
            if rs.header.sh_type != "SHT_RELA" or not secs[rs.header.sh_info].name.startswith(".text"):
                continue
            for r in rs.iter_relocations():
                s = st.get_symbol(r["r_info_sym"])
                if isinstance(s["st_shndx"], int) and s["st_shndx"] in loc:
                    same += 1
                elif s["st_shndx"] == "SHN_UNDEF":
                    undef.append(s.name)
    return same, undef, defined


def control(root, units):
    objs = sorted(glob.glob(os.path.join(root, "release/deps/requests-*-cgu.*.rcgu.o.rcgu.o")))
    if not objs:
        raise SystemExit("FAILED: no post-ThinLTO objects under " + root)
    same, undef, defined = 0, [], set()
    for p in objs:
        s, u, d = scan(p)
        same += s
        undef += u
        defined |= d
    cross = [n for n in undef if n in defined]
    return {"units": units, "objects": len(objs), "same_object_refs": same, "cross_object_refs": len(cross),
            "cross_object_targets": len(set(cross)), "promoted_locations": len(defined)}


def main(argv):
    out = [control(*a.split("=")) for a in argv if not a.startswith("--")]
    for d in out:
        print(f"units {d['units']}: {d['objects']} objects, Location refs from code: same object "
              f"{d['same_object_refs']}, other object {d['cross_object_refs']} "
              f"({d['cross_object_targets']} promoted targets of {d['promoted_locations']})")
    if "--write" in argv:
        (HERE / "xref-control.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return out


if __name__ == "__main__":
    main(sys.argv[1:])
