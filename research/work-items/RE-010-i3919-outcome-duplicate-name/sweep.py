"""RE-010 #3919: rebuild source variants of check_duplicate and compare each with node #115 0x3c0a360 (probe log).

Each variant replaces one part of State::check_duplicate in main.rs (the id iterator, the map lookup or the text
comparison), builds the binary with cargo and prints the built size and the number of differing instructions after
masking displacements of 5 or more hex digits. Variant "best" is main.rs as committed.
Usage: sweep.py [variant ...]   (default: all)
"""
import difflib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
START, SIZE = 0x3C0A360, 587
BEST_ITER = "q.outcome_ids()"
BEST_GET = "let o = self.outcome_opt(id).ok_or(ActionError::Code(8))?;"
BEST_COND = "(o.name.as_str(), o.description.as_str()) == (new.name.as_str(), new.description.as_str())"
BEST = dict(ITER=BEST_ITER, GET=BEST_GET, COND=BEST_COND)
VARIANTS = dict(
    best=(),
    inline_iter=(("ITER", "std::iter::once(q.fallback).chain(q.outcomes.iter().copied())"),),
    map_get=(("GET", "let o = self.outcomes.get(&id).ok_or(ActionError::Code(8))?;"),),
    result_helper=(("GET", "let o = self.outcome(id)?;"),),
    string_eq=(("COND", "o.name == new.name && o.description == new.description"),),
    string_bitand=(("COND", "(o.name == new.name) & (o.description == new.description)"),),
    new_first=(("COND", "(new.name.as_str(), new.description.as_str()) == (o.name.as_str(), o.description.as_str())"),),
)
DISP = re.compile(r"0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+")


def text(path):
    elf = ELFFile(open(path, "rb"))
    sec = elf.get_section_by_name(".text")
    return open(path, "rb").read(), sec["sh_offset"] - sec["sh_addr"], elf


def norm(ins):
    return ins.mnemonic + " " + DISP.sub("X", ins.op_str)


def main():
    src = (HERE / "main.rs").read_text()
    for part, best in BEST.items():
        if src.count(best) != 1:
            raise SystemExit("main.rs does not hold the best " + part)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    tb, toff, _ = text(ROOT / "artifacts/node/115/hl-node")
    want = [norm(i) for i in md.disasm(tb[START + toff:START + toff + SIZE], START)]
    names = sys.argv[1:] or list(VARIANTS)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for name in names:
            body = src
            for part, new in VARIANTS[name]:
                body = body.replace(BEST[part], new)
            crate = Path(tmp, "crate")
            crate.mkdir(exist_ok=True)
            for f in ("Cargo.toml", "Cargo.lock"):
                (crate / f).write_text((HERE / f).read_text().replace("../../../", str(ROOT) + "/"))
            (crate / "main.rs").write_text(body)
            env = dict(os.environ, CARGO_TARGET_DIR=tmp + "/t", CARGO_INCREMENTAL="0",
                       RUSTFLAGS="-Csymbol-mangling-version=v0")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                           check=True, env=env, cwd=crate, stderr=subprocess.DEVNULL)
            mb, moff, me = text(Path(tmp, "t/release/outcome_dup"))
            sym = [s for s in me.get_section_by_name(".symtab").iter_symbols()
                   if "check_duplicate" in s.name and s["st_size"]][0]
            at = sym["st_value"] + moff
            got = [norm(i) for i in md.disasm(mb[at:at + sym["st_size"]], START)]
            diff = [line for line in difflib.unified_diff(want, got, lineterm="", n=0)
                    if line[:1] in "+-" and line[:3] not in ("+++", "---")]
            print("%-14s built %3d B, %3d instructions (target %d B, %d); differing lines %d" % (
                name, sym["st_size"], len(got), SIZE, len(want), len(diff)), flush=True)


if __name__ == "__main__":
    main()
