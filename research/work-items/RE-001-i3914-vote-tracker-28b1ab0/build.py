"""Compile the 20/20-byte tracker using the #3914 two-map traversal."""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = runpy.run_path(str(HERE.parent / "RE-001-i3914-digest-vote-pair-115/build.py"))


def prepare(path):
    shutil.copytree(PAIR["SOURCE"], path)
    main, base = path / "src/main.rs", path / "base/src/lib.rs"
    src, lib = PAIR["traversal"](main.read_text(encoding="utf-8"), base.read_text(encoding="utf-8"), False)
    src = PAIR["replace"](src, "    pub fn count<", "    #[inline(always)]\n    pub fn count<")
    lib = PAIR["replace"](lib, "    fn sat_sum(self)", "    #[inline(always)]\n    fn sat_sum(self)")
    main.write_text(src[:src.index("type HashSignatures")] + (HERE / "vote.rs").read_text(encoding="utf-8"), encoding="utf-8")
    base.write_text(lib + (HERE / "stake.rs").read_text(encoding="utf-8"), encoding="utf-8")


def plain(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))


def compile_probe(folder, out, trees=()):
    flags = ["-Csave-temps", "-Csymbol-mangling-version=v0"]
    flags.extend(f"-Cllvm-args=-force-attribute={s}:noinline" for s in trees)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=" ".join(flags),
               CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-q"],
                   cwd=folder, env=env, check=True)
    objects = sorted((out / "release/deps").glob("signature_pair_probe*.o"))
    names = set()
    for path in objects:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                n = sym.name
                if (sym["st_size"] and all(k in n for k in ("5btree3map", "4Iter", "7Address",
                                                            "9Signature", "4next"))
                        and ("6Record" in n or "5Votes" in n)):
                    names.add(n)
    if len(names) != 2 or (trees and names != set(trees)):
        raise ValueError("two BTreeMap iterators expected")
    return objects, sorted(names)


def extract(paths, wanted):
    found = {}
    for path in paths:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                key = plain(sym.name)
                if key not in wanted or not sym["st_size"]:
                    continue
                idx = sym["st_shndx"]
                sec = elf.get_section(idx)
                if (sym["st_info"]["type"] != "STT_FUNC" or sym["st_value"] or
                        sym["st_size"] != sec.data_size):
                    raise ValueError(f"ambiguous function {key}")
                fields = []
                rel = elf.get_section_by_name(".rela" + sec.name)
                if rel:
                    if rel["sh_info"] != idx:
                        raise ValueError("relocation section")
                    for r in rel.iter_relocations():
                        ref = syms.get_symbol(r["r_info_sym"])
                        label = ref.name or elf.get_section(ref["st_shndx"]).name
                        fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], plain(label)])
                value = sec.data(), sorted(fields)
                if key in found and found[key] != value:
                    raise ValueError(f"conflicting codegen units for {key}")
                found[key] = value
    return found


def rebuild():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cwd = Path(tmp) / "harness"
        prepare(cwd)
        paths, trees = compile_probe(cwd, cwd.parent / "baseline")
        name = "a28b1ab0"
        baseline = extract(paths, {name})[name]
        results = []
        for tag in ("one", "two"):
            paths, _ = compile_probe(cwd, cwd.parent / tag, trees)
            main = extract(paths, {name})[name]
            helpers = extract(paths, {n for _, kind, _, n in main[1] if kind == 4})
            results.append((main, helpers))
        if results[0] != results[1]:
            raise ValueError("nondeterministic objects")
        return baseline, *results[0], trees
