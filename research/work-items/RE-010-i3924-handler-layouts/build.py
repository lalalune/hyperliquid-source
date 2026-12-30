"""Offline object-only Rust 1.95.0 build. No Cargo, linking or execution."""
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def inputs():
    err = (ITEMS / "RE-010-node115-dispatch-low-asset-scopes/lib/err.rs").read_text(encoding="utf-8")
    for old, new in (("TooMany(*const ())", "TooMany(usize)"),
                     ("Last = 0x1a1,", "Disabled = 0xdf, BadPercent = 0xde, "
                      "PerpOnly(&'static str) = 0x104, Last = 0x1a1,")):
        if err.count(old) != 1:
            raise ValueError("error model changed")
        err = err.replace(old, new)
    return {"err.rs": err, "handler.rs": (HERE / "handler.rs").read_text(encoding="utf-8"),
            "allocator.rs": (ITEMS / "RE-010-i3924-ad23-liquidate-handlers/allocator.rs").read_text(encoding="utf-8")}


def build(uc):
    sources = inputs()
    for layout in ("central", "timed", "recording"):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            for path, text in sources.items():
                (work / path).write_text(text, encoding="utf-8")
            args = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
                    "-O", "-Coverflow-checks=yes", "-Ccodegen-units=8",
                    "-Cllvm-args=-phi-node-folding-threshold=0", "--cfg", layout,
                    "--emit=obj", "-Clto=thin", "--remap-path-prefix=" + name + "=/probe", "handler.rs"]
            subprocess.run(args, cwd=work, check=True)
            yield extract(uc, work, layout, "8trailing17h")


def extract(uc, work, layout, symbol):
    found = []
    for path in work.glob("handler*.o"):
        obj = uc.Object(path.read_bytes())
        for names, section, pos, size in obj.functions():
            if not any(symbol in n for n in names):
                continue
            if pos or size != len(obj.section(section)):
                raise ValueError("partial function")
            body, _ = obj.body(section, pos, size)
            fields = sorted(obj.relocations(section))
            found.append((body, fields))
    (body, fields), = found
    return layout, body, fields


def liquidation_sources():
    root = ITEMS / "RE-010-i3924-ad23-liquidate-handlers"
    paths = ("handler.rs", "admission.rs", "resolver.rs", "allocator.rs",
             "l1/src/dex_registry/clearinghouses.rs")
    files = {path: (root / path).read_text(encoding="utf-8") for path in paths}
    # Both authorization sites call the same helper in each outer layout.
    # The two tree iterators are inlined, with no separate next_tree call.
    changes = (
        ("admission.rs", "#[inline(always)]\nfn admit(", "#[inline(never)]\nfn admit("),
        ("handler.rs", "let vaults = &ctx.vaults;", ""),
        ("handler.rs", "admission::other(&key, user, ctx, vaults)?;", "authorize(&key, user, ctx)?;"),
        ("resolver.rs", "Self::Tree(t) => next_tree(t),", "Self::Tree(t) => t.next(),"),
        ("handler.rs", """let mut iter = assets.iter().fuse();
                while iter.len() != 0 {
                    let &asset = iter.next().unwrap();""", "for &asset in assets {"),
    )
    for path, old, new in changes:
        if files[path].count(old) != 1:
            raise ValueError("liquidation input changed")
        files[path] = files[path].replace(old, new)
    return files


def liquidation(uc):
    files = liquidation_sources()
    rust = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    for layout in ("timed", "recording"):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            for path, text in files.items():
                (work / path).parent.mkdir(exist_ok=True, parents=True)
                (work / path).write_text(text, encoding="utf-8")
            remap = ["--remap-path-prefix=" + name + "=/liquidate",
                     "--remap-path-prefix=" + sysroot + "/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"]
            subprocess.run(rust + ["--crate-type=rlib"] + remap + ["resolver.rs"], cwd=work, check=True)
            subprocess.run(rust + ["-Ccodegen-units=8", "-Cllvm-args=-phi-node-folding-threshold=0"]
                           + remap + ["--crate-type=bin", "--emit=obj", "-Clto=thin", "--extern",
                                      "resolver=libresolver.rlib", "--cfg", layout, "handler.rs"],
                           cwd=work, check=True)
            yield extract(uc, work, layout, "9liquidate17h")
