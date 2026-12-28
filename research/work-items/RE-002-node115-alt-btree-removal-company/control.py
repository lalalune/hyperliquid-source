#!/usr/bin/env python3
__doc__ = ("Control for RE-002-node115-alt-btree-removal-company: sizes of the bulk_push bodies in a harness build. "
           "control.py OBJDIR prints, for each matched key/value pair, the size of every post-ThinLTO bulk_push body and "
           "whether it calls bulk_steal_left as a separate function. Run it on a build of this packet harness and on a "
           "build of RE-008-alt-global-votes/harness (no removal company) to compare.")
import glob, re, subprocess, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

NL = chr(10)
PAIRS = [("EthEventId/UniqueKeyState (0x1d3e0d0, 0x4cc6a70: 1673 B)", "bridge::EthEventId", "UniqueKeyState<alt_state_decode::UserUsd"),
         ("User/MultiSigSigners (0x35479c0: 1714 B)", "alt_state_decode::User,", "agents::MultiSigSigners")]


def demangle(names):
    out = subprocess.run(["c++filt"], input=NL.join(names), capture_output=True, text=True, check=True).stdout
    return re.sub(r"\[[0-9a-f]+\]", "", out).split(NL)


def bodies(objdir):
    for path in sorted(glob.glob(objdir + "/*alt_state_decode*.o")):
        if open(path, "rb").read(4) != b"\x7fELF":
            continue
        elf = ELFFile(open(path, "rb"))
        syms = list(elf.get_section_by_name(".symtab").iter_symbols())
        in_section = dict()
        for s in syms:
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
                in_section.setdefault(s["st_shndx"], s.name)

        def name(s):
            return in_section.get(s["st_shndx"], "") if s["st_info"]["type"] == "STT_SECTION" else s.name
        rel = dict()
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                rel.setdefault(sec["sh_info"], []).extend((r["r_offset"], name(syms[r["r_info_sym"]])) for r in sec.iter_relocations())
        for s in syms:
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int) and "bulk_push" in s.name:
                lo, hi = s["st_value"], s["st_value"] + s["st_size"]
                yield s.name, s["st_size"], [n for o, n in rel.get(s["st_shndx"], []) if lo <= o < hi]


def main(objdir):
    found = list(bodies(objdir))
    names = demangle([n for n, _, _ in found])
    for (n, size, callees), d in zip(found, names):
        for label, k, v in PAIRS:
            if k in d and v in d:
                steal = any("bulk_steal_left" in c for c in demangle(callees))
                print(label, "| probe bulk_push", size, "B | calls bulk_steal_left:", steal)


if __name__ == "__main__":
    main(sys.argv[1])
