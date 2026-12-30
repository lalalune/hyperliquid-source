"""Compile Rust objects only. Neither Linux program is linked or run."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
SELECTOR = ITEMS / "RE-010-i3924-ad23-liquidgroup-selectors/groups.rs"
LIB = ITEMS / "RE-010-node115-dispatch-low-asset-scopes/lib"
B19 = ITEMS / "RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src"


def one(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected source anchor " + old)
    return text.replace(old, new)


def classifier(td):
    err = one((LIB/"err.rs").read_text(encoding="utf-8"), "TooMany(*const ())",
              "TooMany(std::mem::MaybeUninit<*const ()>)")
    (td/"opaque_err.rs").write_text(err, encoding="utf-8")
    source = one((B19/"resolve.rs").read_text(encoding="utf-8"), "black_box((id, meta.spot_infos.len()));",
                 "black_box((id, meta));")
    (td/"resolve.rs").write_text(source, encoding="utf-8")
    text = (LIB/"lib.rs").read_text(encoding="utf-8").replace("../../", str(LIB)+"/../../")
    text = one(text, "pub mod err;", '#[path="opaque_err.rs"] pub mod err;')
    text, count = re.subn(r'(?m)^#\[path = ".*/resolve\.rs"\]$', '#[path="resolve.rs"]', text)
    if count != 1:
        raise ValueError("classifier source")
    (td/"opaque.rs").write_text(text, encoding="utf-8")


def selector(layout, control):
    path = ROOT / "src/node115-base/src/l1_map.rs"
    text = one(SELECTOR.read_text(encoding="utf-8"), "../../../src/node115-base/src/l1_map.rs", str(path))
    text = one(text, """#[cfg(not(replay))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;""", "")
    if layout == "recording":
        text = one(text, "const DEX: usize = 0x7c0;", "const DEX: usize = 0x1330;")
    if not control:
        text = one(text, "if assets.len() > 10_000", "if !(assets.len() <= 10_000)")
    return text


def compile_objects(extract):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as name:
        td = Path(name)
        classifier(td)
        rust = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "--target=x86_64-unknown-linux-gnu",
                f"--remap-path-prefix={td}=/probe", f"--remap-path-prefix={ROOT}=/repository", "-Awarnings"]
        subprocess.run(rust+["--edition=2021", "--crate-type=rlib", "--crate-name=opaque",
                             "-Ccodegen-units=256", "opaque.rs"], cwd=td, check=True)
        for layout in ("timed", "recording"):
            for control in (False, True):
                out = td / (layout + ("-control" if control else ""))
                out.mkdir()
                source = out/"groups.rs"
                source.write_text(selector(layout, control), encoding="utf-8")
                subprocess.run(rust+["--edition=2024", "--crate-name=groups", "-Ccodegen-units=16",
                                     "--extern", "opaque=libopaque.rlib", "--cfg", layout, str(source),
                                     "--crate-type=bin", "-Cembed-bitcode=yes", "-Clto=thin",
                                     "-Cllvm-args=--inline-threshold=225", "-Cllvm-args=-phi-node-folding-threshold=0",
                                     "--emit=obj", "-Csave-temps", "--out-dir", str(out)], cwd=td, check=True)
                yield layout, control, extract(out)
