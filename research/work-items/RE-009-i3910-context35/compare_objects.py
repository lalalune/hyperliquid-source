"""Diagnose the repeat build's differing CGU digest without relaxing any section-body test."""
from hashlib import sha256
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile


def check(test, why):
    if not test:
        raise ValueError(why)


def compare(a, b):
    for file in sorted(a.glob("alt_evm_decode_bin-*.o")):
        other = b/file.name
        x, y = (sha256(f.read_bytes()).hexdigest() for f in (file, other))
        print(file.name, x, y)
        if x == y:
            print("identical object")
            continue
        with file.open("rb") as aa, other.open("rb") as bb:
            u, v = ELFFile(aa), ELFFile(bb)
            diff = []
            for p, q in zip(u.iter_sections(), v.iter_sections(), strict=True):
                check(p.name == q.name and p["sh_type"] == q["sh_type"], "section metadata")
                if p.data() != q.data():
                    diff.append(p.name)
            check(sorted(diff) == [".strtab", ".symtab"], "non-symbol section differs")
            print(u.num_sections(), "sections, differing bytes only in", diff)
            pairs = []
            names = []
            for left, right in zip(u.get_section_by_name(".symtab").iter_symbols(),
                                   v.get_section_by_name(".symtab").iter_symbols(), strict=True):
                def fields(sym):
                    return {k: val for k, val in sym.entry.items() if k != "st_name"}
                check(fields(left) == fields(right), "symbol definition differs")
                if left.name != right.name:
                    old, new = (re.fullmatch(r"(.+)\.llvm\.(\d+)", s.name) for s in (left, right))
                    check(old and new and old[1] == new[1], "unexpected symbol change")
                    pairs.append((old[2], new[2]))
                    names.append(old[1])
            print(len(pairs), "changed numeric .llvm suffixes", sorted(set(pairs)))
            check(len(set(pairs)) == len(dict(pairs)) == len(dict((b, a) for a, b in pairs)), "suffix collision")
            print("PASS identical text, data, relocation arrays, unwind and symbol definitions")


if __name__ == "__main__":
    compare(Path(sys.argv[1]), Path(sys.argv[2]))
