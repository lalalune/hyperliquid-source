#!/usr/bin/env python3
"""Negative control: probe.rs without the second BTreeMap user (fn it).

Rebuilds with the packet flags and compares dedup_by with #115. Without fn it, LLVM inlines
dying_next into the inner BTreeMap drop, that drop stays a call, and dedup_by comes out shorter.
"""
import importlib.util
from pathlib import Path

HERE = Path (__file__).resolve ().parent
spec = importlib.util.spec_from_file_location ("perp_rows_verify", HERE / "verify.py")
v = importlib.util.module_from_spec (spec)
spec.loader.exec_module (v)

IT = "pub fn it(m: BTreeMap<u64, [u64; 10]>) -> u64 {\n    m.into_iter().map(|(k, v)| k ^ v[0]).sum()\n}\n"


def main ():
    source = (HERE / "probe.rs").read_text ()
    v.require (IT in source, "fn it text")
    name = "dedup_by_perp_rows_row40"
    start, end, _ = v.base.FUNCTIONS[name]
    code, relocations = v.build (source.replace (IT, ""))[name]
    calls = sorted (set (s.split ("17h")[0][-40:] for _, _, _, s in relocations))
    print (f"{name} without fn it: built {len (code)} B vs {end - start} B; relocation symbols {calls}")
    v.require (len (code) != end - start, "build without fn it must differ")
    print ("without fn it: rejected")


if __name__ == "__main__":
    main ()
