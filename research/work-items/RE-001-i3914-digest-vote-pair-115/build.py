"""Rebuild a digest vote insertion from the existing sibling harness in scratch."""
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-001-i3914-hash-signature-add-537b870/harness"


def replace(s, before, after):
    if s.count(before) != 1:
        raise ValueError("source anchor " + before)
    return s.replace(before, after)


def helper_sections(paths, fields):
    needed = {name for _, _, _, name in fields if "16binary_search_by" in name}
    clones = {name.removeprefix(".text.") for off, _, _, name in fields
              if off in (0x12c3, 0x12d8, 0x1380, 0x1396)}
    needed.update(clones)
    searches = {}
    for path in paths:
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        symbols = obj.get_section_by_name(".symtab")
        for sym in symbols.iter_symbols():
            name = re.sub(r"\.llvm\.\d+$", "", sym.name)
            if not sym["st_size"] or name not in needed:
                continue
            sec = obj.get_section(sym["st_shndx"])
            body = sec.data()
            if (sym["st_value"] or sym["st_size"] != len(body) or sym["st_info"]["type"] != "STT_FUNC"
                    or name in searches):
                raise ValueError("search symbol")
            rel = obj.get_section_by_name(".rela" + sec.name)
            refs = []
            if rel is not None:
                if rel["sh_info"] != sym["st_shndx"]:
                    raise ValueError("search relocation table")
                for r in rel.iter_relocations():
                    dest = symbols.get_symbol(r["r_info_sym"])
                    label = dest.name or obj.get_section(dest["st_shndx"]).name
                    if label == sym.name:
                        label = name
                    elif label.startswith("anon."):
                        label = re.sub(r"\.llvm\.\d+$", "", label)
                    refs.append([r["r_offset"], r["r_info_type"], r["r_addend"], label])
            searches[name] = dict(body=body.hex(), fields=sorted(refs))
    if set(searches) != needed or len(needed) != 8:
        raise ValueError("missing search definitions")
    extra = {k: searches.pop(k) for k in sorted(clones)}
    return searches, extra


def traversal(text, lib, digest_first):
    # Use the two maps and combined filter from the open-vote counter.
    text = replace(text, "        map.iter()\n            .map(|(_, r)| {",
                   "        map.iter()\n            .map(|(_, r)| r)\n            .map(|r| {")
    text = replace(text, """.filter(|(d, _)| Some(*d) != done)
                    .filter(|(_, v)| v.contains(signer))""",
                   ".filter(|(d, v)| done != Some(*d) && v.contains(signer))")
    lib = replace(lib, """match a.checked_add(b) {
        Some(x) => x,
        None => a.saturating_add(b),
    }""", """let (sum, carry) = a.overflowing_add(b);
    if carry { a.saturating_add(b) } else { sum }""")
    if digest_first:
        text = replace(text, "D: Ord + Copy", "D: Ord + Clone")
    else:
        text = replace(text, "K: Ord + Copy", "K: Ord + Clone")
        text = replace(text, "signer, digest.clone(), key.clone(),",
                       "signer, key.clone(), digest.clone(),")
        text = replace(text, "        d: D,\n        k: K,", "        k: K,\n        d: D,")
    return text, lib


def compile_case(iterators=(), array=False, revised=False, digest_first=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cwd = Path(tmp) / "harness"
        shutil.copytree(SOURCE, cwd)
        app, base = cwd / "src/main.rs", cwd / "base/src/lib.rs"
        text = replace(app.read_text(encoding="utf-8"), "    pub fn count<", "    #[inline(always)]\n    pub fn count<")
        if array:
            start = text.index("        for signer in x")
            end = text.index("        {", start)
            text = text[:start] + """        for signer in [x.first.map(Signer::First),x.second.map(Signer::Second)].into_iter().flatten()
""" + text[end:]
        if revised:
            text, lib = traversal(text, base.read_text(encoding="utf-8"), digest_first)
            base.write_text(lib, encoding="utf-8")
        app.write_text(text, encoding="utf-8")
        base.write_text(replace(base.read_text(encoding="utf-8"), "    fn sat_sum(self)", "    #[inline(always)]\n    fn sat_sum(self)"), encoding="utf-8")
        flags = "-C save-temps -C symbol-mangling-version=v0"
        for name in iterators:
            flags += f" -Cllvm-args=-force-attribute={name}:noinline"
        out = Path(tmp) / "out"
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=flags,
                   CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                       cwd=cwd, env=env, check=True)
        trees, functions = set(), []
        for path in (out / "release/deps").glob("signature_pair_probe*.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                n = sym.name
                if (sym["st_size"] and all(k in n for k in ("5btree3map", "4Iter", "7Address", "9Signature", "4next"))
                        and (("4Itery" in n and "6Record" in n) or "5Votes" in n)):
                    trees.add(n)
                if n != "a537b870" or not sym["st_size"]:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                body = sec.data()
                if sym["st_value"] or sym["st_size"] != len(body) or sym["st_info"]["type"] != "STT_FUNC":
                    raise ValueError("tracker function extent")
                rel = obj.get_section_by_name(".rela" + sec.name)
                if rel["sh_info"] != sym["st_shndx"]:
                    raise ValueError("tracker relocation table")
                fields = []
                for r in rel.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    label = ref.name or obj.get_section(ref["st_shndx"]).name
                    # Keep names and local ordinals but omit ThinLTO's per-object suffix.
                    fields.append([r["r_offset"], r["r_info_type"], r["r_addend"],
                                   re.sub(r"\.llvm\.\d+$", "", label)])
                if revised:
                    import unwind_compare_115 as uc
                    unit = uc.Object(path.read_bytes())
                    frame = unit.frame(sym["st_shndx"], 0)
                    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
                              if k in uc.FIELDS or k == "sites"}
                    functions.append((body, sorted(fields), unwind))
                else:
                    functions.append((body, sorted(fields)))
        if len(trees) != 2:
            raise ValueError("tree iterator specializations")
        result, = functions
        if iterators and not array and not revised:
            searches, clones = helper_sections((out / "release/deps").glob("signature_pair_probe*.o"), result[1])
            result = (*result, searches, clones)
        return result, sorted(trees)


def rebuild():
    baseline, trees = compile_case()
    direct, _ = compile_case(trees)
    repeat, _ = compile_case(trees)
    if repeat != direct:
        raise ValueError("different clean builds")
    array, _ = compile_case(trees, array=True)
    refined, _ = compile_case(trees, revised=True)
    duplicate, _ = compile_case(trees, revised=True)
    if refined != duplicate:
        raise ValueError("different traversal builds")
    control, _ = compile_case(trees, revised=True, digest_first=True)
    if control[1:] != refined[1:]:
        raise ValueError("control relocation or frame drift")
    return direct, baseline, array, refined, control[0]
