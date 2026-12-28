"""RE-009 #3910. Rebuild the bounded probes offline. All source edits are temporary."""
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from verify import HERE, ROOT, require, digest, unwind, verify, location, LOCATION

RAYON = ROOT / "src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0"
PROBES = {80: HERE.parent / "RE-009-i3910-par-collect/rebuild",
          48: HERE.parent / "RE-010-node115-reassess-collect"}
LOOP = """for mut other in list {
                    self.append(&mut other);
                }"""
BORROW = """for ref mut other in list {
                    self.append(other);
                }"""
COLLECT = "_ZN5rayon4iter13from_par_iter16collect_extended17h"


def stage(tmp, stride, loop):
    probe = PROBES[stride]
    vendor = tmp / "rayon"
    shutil.copytree(RAYON, vendor)
    src = vendor / "src/iter/extend.rs"
    text = src.read_text(encoding="utf-8")
    require(text.count(LOOP) == 1, "vendored append")
    src.write_text(text.replace(LOOP, loop), encoding="utf-8")

    # Resolve existing path patches from the upstream probe directory.
    def redirect(match):
        p = (probe / match[1]).resolve()
        return 'path = "' + ("rayon" if p == RAYON.resolve() else str(p)) + '"'

    manifest = (probe / "Cargo.toml").read_text(encoding="utf-8")
    (tmp / "Cargo.toml").write_text(re.sub(r'path = "(\.\./[^"]+)"', redirect, manifest), encoding="utf-8")
    shutil.copyfile(probe / "Cargo.lock", tmp / "Cargo.lock")
    if stride == 80:
        s = (probe / "main.rs").read_text(encoding="utf-8")
        variant = "Full { head: [u64; 3], data: Vec<u8>, items: Vec<Item>, tail: u64 },"
        require(s.count(variant) == 1, "80-byte row template")
        s = s.replace(variant, "Full(Payload),")
        s, count = re.subn(r"Some\(Out::Full \{(.*?)\}\)", r"Some(Out::Full(Payload {\1}))", s)
        require(count == 2, "row constructors")
        for field, value in [("data", "black_box(k.0.to_vec())"), ("items", "Vec::new()")]:
            prefix = field + ": "
            require(s.count(prefix+value) == 2, "row vectors")
            s = s.replace(prefix+value, prefix+f"std::mem::ManuallyDrop::new({value})")
        (tmp / "main.rs").write_text(s + "\n" + (HERE / "row_drop.rs").read_text(encoding="utf-8"), encoding="utf-8")
    else:
        (tmp / "src").mkdir()
        s = (probe / "src/lib.rs").read_text(encoding="utf-8")
        require("Vec<[u64; 19]>" in s, "48-byte probe template")
        s = s.replace("[u64; 19]", "[u64; 2]").replace("; 19]", "; 2]").replace("152);", "16);")
        (tmp / "src/lib.rs").write_text(s, encoding="utf-8")


def extract(obj, stride):
    data = obj.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    table = elf.get_section_by_name(".symtab")
    callers, found = {}, {}
    for sec in elf.iter_sections():
        if not sec.name.startswith(".rela.text."):
            continue
        for r in sec.iter_relocations():
            key = table.get_symbol(r["r_info_sym"]).name
            if key.startswith(COLLECT):
                callers[key] = sec.name.removeprefix(".rela.text.")
    for sym in table.iter_symbols():
        if not sym.name.startswith(COLLECT) or sym["st_shndx"] == "SHN_UNDEF":
            continue
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                and sec.name == ".text." + sym.name and sym["st_size"] == len(body),
                "compiler extent")
        rel = elf.get_section_by_name(".rela" + sec.name)
        require(rel["sh_info"] == idx and rel["sh_type"] == "SHT_RELA", "text RELA")
        fields = []
        for r in rel.iter_relocations():
            ref = table.get_symbol(r["r_info_sym"])
            name = ref.name or elf.get_section(ref["st_shndx"]).name
            if name.startswith(".data.rel.ro."):
                loc = elf.get_section(ref["st_shndx"])
                require(ref["st_value"] == 0 and name == loc.name, "Location address")
                refs = elf.get_section_by_name(".rela" + name)
                ptr, = refs.iter_relocations()
                require(refs["sh_info"] == ref["st_shndx"] and ptr["r_offset"] == 0
                        and ptr["r_info_type"] == 1, "Location file RELA")
                path = table.get_symbol(ptr["r_info_sym"])
                pos = path["st_value"] + ptr["r_addend"]
                location(loc.data(), elf.get_section(path["st_shndx"]).data()[pos:][:len(LOCATION)])
            fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=r["r_addend"], symbol=name))
        frame = unwind.Object(data).frame(idx, 0)
        found[sym.name] = (body, fields, frame)
    return callers, found


def build(stride, loop):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        tmp = Path(folder)
        stage(tmp, stride, loop)
        cmd = ["cargo", "+1.95.0", "rustc", "--quiet", "--locked", "--offline", "--release", "-j1"]
        flags = ""
        if stride == 80:
            glob = "par_collect-*.par_collect.*.rcgu.o"
            cmd += ["--", "-Csave-temps", "-Ccodegen-units=7", "-Cllvm-args=--enable-load-pre=false",
                    "-Cllvm-args=--inline-threshold=235", "-Cllvm-args=--import-instr-limit=60",
                    "-Cllvm-args=--inline-memaccess-cost=10", "--emit=llvm-ir,obj,link"]
        else:
            glob = "reassess_collect.reassess_collect.*.rcgu.o"
            flags = f"-C link-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix={tmp}=/src"
            cmd += ["--lib", "--", "-Csave-temps", "-Ccodegen-units=7",
                    "-Cllvm-args=--import-instr-limit=60", "-Cllvm-args=--inline-threshold=235",
                    "-Cllvm-args=--enable-load-pre=false", "--emit=llvm-ir,link"]
        print(stride, "B", "borrow" if loop == BORROW else "value", *cmd, flush=True)
        sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
        rust = LOCATION.decode().split("/library/")[0]
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
        require("commit-hash: "+rust.rsplit("/", 1)[1] in compiler
                and "host: x86_64-unknown-linux-gnu" in compiler, "compiler identity")
        flags += f" --remap-path-prefix={sysroot}/lib/rustlib/src/rust={rust}"
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "target"), RUSTFLAGS=flags.strip())
        subprocess.run(cmd, check=True, cwd=tmp, env=env)
        callers, found = {}, {}
        for obj in (tmp / "target/release/deps").glob(glob):
            edges, items = extract(obj, stride)
            callers.update(edges)
            found.update(items)
        require(len(found) == (2 if stride == 80 else 1), "Rust collector count")
        results = {}
        for name, (body, fields, frame) in found.items():
            caller = callers[name]
            if stride == 48:
                require(caller == "collect_rows", "dex harness edge")
                start = 0x231eb90
            else:
                which, = [k for k in ("build_a", "build_b") if k in caller]
                start = {"build_a": 0x231ef30, "build_b": 0x231e880}[which]
            require(start not in results, "probe edge uniqueness")
            row = dict(symbol=name, caller=caller, source_body_sha256=digest(body),
                       relocations=fields, frame={k: v.hex() if isinstance(v, bytes) else v
                                                  for k, v in frame.items()})
            results[start] = (body, row)
        return results


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write local packet evidence")
    args = ap.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip(), flush=True)
    print(subprocess.check_output(["cargo", "+1.95.0", "-V"], text=True).strip(), flush=True)
    rows = {}
    for stride in (48, 80):
        rows.update(build(stride, BORROW))
    verify(rows, args.write)

