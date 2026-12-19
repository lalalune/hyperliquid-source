#!/usr/bin/env python3
"""Controls for census.py from offline thin-LTO harness builds (nothing is executed).

    python3 harness_control.py [--write] ROOT=UNITS ...

Each ROOT is a Cargo target dir built by
research/work-items/RE-002-i11391-codegen-units-sweep/cgu_build.sh (requests harness,
thin LTO, -C save-temps), e.g. work/i11391-dupb/16=16. For every post-ThinLTO object
`requests-<h>.<crate>-<h>.<crate>.<h>-cgu.N.rcgu.o.rcgu.o` it lists the Location
records (R_X86_64_64 into a string ending in .rs, then length, line, column) in its
.data.rel.ro* sections, and checks:
  a. no object holds two records with the same (file, line, column);
  b. the linked executable's records (census.locations) appear in the order of the
     objects sorted by file name, each object's records contiguous (the linked sequence
     is a subsequence of that concatenation; the rest are dropped by --gc-sections);
  c. per crate, census.min_objects of its records never exceeds its object count.
"""
import collections
import glob
import json
import os
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census as C  # noqa: E402


def obj_locs(path):
    out = []
    with open(path, "rb") as fh:
        e = ELFFile(fh)
        secs = list(e.iter_sections())
        symtab = e.get_section_by_name(".symtab")
        for rs in secs:
            if rs.header.sh_type != "SHT_RELA":
                continue
            tgt = secs[rs.header.sh_info]
            if not tgt.name.startswith(".data.rel.ro"):
                continue
            data = tgt.data()
            for r in rs.iter_relocations():
                o = r["r_offset"]
                if r["r_info_type"] != 1 or o % 8 or o + 24 > len(data):
                    continue
                ln, line, col = struct.unpack_from("<QII", data, o + 8)
                if not (4 <= ln < 400 and 0 < line < 200000 and 0 < col < 1000):
                    continue
                sym = symtab.get_symbol(r["r_info_sym"])
                if not isinstance(sym["st_shndx"], int):
                    continue
                ss = secs[sym["st_shndx"]]
                if ss.header.sh_type == "SHT_NOBITS":
                    continue
                so = sym["st_value"] + r["r_addend"]
                s = ss.data()[so:so + ln].rstrip(b"\0")
                if s.endswith(b".rs"):
                    out.append((s.decode("utf8", "replace"), line, col))
    return out


def is_subsequence(small, big):
    it = iter(big)
    return all(any(x == y for y in it) for x in small)


def control(root, units):
    objs = sorted(glob.glob(os.path.join(root, "release/deps/requests-*-cgu.*.rcgu.o.rcgu.o")))
    if not objs:
        raise SystemExit("FAILED: no post-ThinLTO objects under " + root)
    per, dup, cat = collections.defaultdict(list), 0, []
    for p in objs:
        name = os.path.basename(p)
        crate = re.match(r"^requests-[0-9a-f]+\.(.+?)-[0-9a-f]{16}\.", name).group(1)
        recs = obj_locs(p)
        dup += sum(n - 1 for n in collections.Counter(recs).values() if n > 1)
        per[crate].append(recs)
        cat += recs
    linked = [(f, l, c) for _, f, l, c in C.locations(Path(root, "release/requests").read_bytes())]
    crates = {}
    for k, objl in sorted(per.items()):
        recs = [r for o in objl for r in o]
        crates[k] = {"objects": len(objl), "objects_with_records": sum(1 for o in objl if o),
                     "records": len(recs), "min_objects": C.min_objects(recs)}
    return {"units": units, "objects": len(objs), "object_records": len(cat),
            "duplicates_inside_one_object": dup, "linked_records": len(linked),
            "linked_in_object_name_order": is_subsequence(linked, cat),
            "bound_never_exceeds_objects": all(v["min_objects"] <= v["objects"] for v in crates.values()),
            "crates": {k: crates[k] for k in ("deps_requests", "chrono", "serde_json")}}


def main(argv):
    out = [control(*a.split("=")) for a in argv if not a.startswith("--")]
    for d in out:
        print(f"units {d['units']}: objects {d['objects']}, records {d['object_records']}, in-object duplicates "
              f"{d['duplicates_inside_one_object']}, linked {d['linked_records']} in name order "
              f"{d['linked_in_object_name_order']}, harness crate bound "
              f"{d['crates']['deps_requests']['min_objects']} of {d['crates']['deps_requests']['objects']} objects")
    if "--write" in argv:
        (HERE / "harness-control.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return out


if __name__ == "__main__":
    main(sys.argv[1:])
