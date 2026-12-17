#!/usr/bin/env python3
"""Negative controls for RE-009-node115-archive-index-read.

Each control edits src/node115-db/archive-block/index.rs in place, builds the probe with build.sh into
a scratch directory, compares the smaller Table::read instantiation (EvmTxLookup) with #115 0x2698760,
and restores the file. Usage: controls.py SCRATCH_DIR. MIT.
"""
import glob, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import match  # noqa: E402

SRC = os.path.join(ROOT, "src/node115-db/archive-block/index.rs")


def no_split(s):
    a = s.index("mod table {")
    b = s.index("\n}\n", a)
    inner = s[s.index("use super::*;", a) + len("use super::*;"):b]
    inner = "\n".join(l[4:] if l.startswith("    ") else l for l in inner.split("\n"))
    head = s[:s.index("pub(crate) use table::Table;")]
    return head + inner.strip("\n") + "\n" + s[b + 3:]


def err_wild(s):
    assert "Err(_e) => return None," in s
    return s.replace("Err(_e) => return None,", "Err(_) => return None,")


CONTROLS = [("no-module-split", no_split), ("err-wildcard", err_wild)]


def sections(deps):
    from elftools.elf.elffile import ELFFile
    out = []
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            for sec in ELFFile(f).iter_sections():
                if sec.name.startswith(".text.") and "5Table4read17h" in sec.name:
                    out.append((len(sec.data()), sec.name, sec.data()))
    return sorted(out)


def main():
    scratch = sys.argv[1]
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    end = match.fde_end(data)
    tgt = data[text["offset"] + match.START - text["address"]:text["offset"] + end - text["address"]]
    orig = open(SRC).read()
    try:
        for name, edit in CONTROLS:
            open(SRC, "w").write(edit(orig))
            out = os.path.join(scratch, name)
            deps = subprocess.run(["bash", os.path.join(HERE, "build.sh"), out], capture_output=True,
                                  text=True, check=True).stdout.strip()
            secs = sections(deps)
            size, sec, body = secs[0]
            eq = sum(1 for a, c in zip(body, tgt) if a == c)
            ret = b"\x48\x89\xd8\x48\x81\xc4" in body
            print("%s: %s %d B (target %d B), raw equal %d, epilogue mov rax,rbx present: %s"
                  % (name, sec.split("17h")[0], size, len(tgt), eq, ret))
    finally:
        open(SRC, "w").write(orig)


if __name__ == "__main__":
    main()
