"""Build the event probe with the offline query harness and pinned hex formatter."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib

import compiler

HERE, ROOT, q = compiler.HERE, compiler.ROOT, compiler.q
EVM = HERE.parent / "RE-011-node115-evm-block-writers/harness"
STARTUP = ROOT / "src/node115-startup-output"
AUX = HERE.parent / "RE-012-node115-aux-output"
VERSION = "1.14.0"
NAME = "const-hex-"+VERSION+".crate"


def source(out):
    """Verify an existing crate archive against the EVM probe's Cargo.lock."""
    lock = tomllib.loads((EVM / "Cargo.lock").read_text())
    dep, = [item for item in lock["package"] if item["name"] == "const-hex"]
    if dep["version"] != VERSION:
        raise ValueError("EVM probe uses a different hex formatter")
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    paths = [ROOT / "work" / NAME, *sorted(cache.glob("*/"+NAME))]
    for path in paths:
        if path.is_file():
            break
    else:
        raise FileNotFoundError(f"Put the pinned {NAME} in work/ or use a populated Cargo cache")
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != dep["checksum"]:
            raise ValueError("const-hex archive checksum")
        f.seek(0)
        with tarfile.open(fileobj=f) as crate:
            crate.extractall(path=out, filter="data")
    return out / ("const-hex-"+VERSION)


def references(out):
    """Use only the actual formatter dependencies and startup settings."""
    dest = out / "reference"
    dest.mkdir()
    vendor = ROOT / "src/node115-db/vendor"
    result = ["-Ldependency="+str(dest)]
    for name, edition, src in (
        ("cfg_if", 2018, ROOT / "src/net-utils/vendor/cfg-if-1.0.5"),
        ("cpufeatures", 2018, vendor / "cpufeatures-0.2.17"),
        ("const_hex", 2021, source(dest)),
        ("startup", 2021, STARTUP),
    ):
        path = dest / ("lib"+name+".rlib")
        extra = ['--cfg', 'feature="std"', '--cfg', 'feature="alloc"', *result] if name == "const_hex" else []
        subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", "-Copt-level=3", "-Clinker-plugin-lto",
                        "-Coverflow-checks=yes", "--crate-name="+name, f"--edition={edition}", *extra,
                        "-o", path, src / "src/lib.rs"], cwd=dest, check=True)
        result.extend(["--extern", name+"="+str(path)])
    return result[:1]+result[-4:]


def link(p, libs, dest, *, prepared=True, tests=False, control=None):
    dest.mkdir()
    shutil.copytree(p / "node/src", dest / "src")
    source_file = dest / "src/lib.rs"
    source_file.write_text(source_file.read_text()+"\npub mod diag;\n")
    code = (HERE / "events.rs").read_text()
    if control == "name":
        code = compiler.tools.replace_once(code, '"block_number",', '"block_numbex",')
    elif control == "vector":
        code = compiler.tools.replace_once(code, "let list = self.0.as_slice();", "let list = &self.0;")
    elif control is not None:
        raise ValueError("control")
    if tests:
        code += '\n#[path="cases.rs"]\npub mod cases;\n'
        shutil.copyfile(HERE / "cases.rs", dest / "src/cases.rs")
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
        shutil.copyfile(AUX / "writers.tsv", dest / "writers.tsv")
    else:
        main = (p / "hl/src/main.rs").read_text()
        (dest / "main.rs").write_text(compiler.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"))
    (dest / "src/diag.rs").write_text(code)
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    flags = ["--cfg", "projected"] if prepared else []
    subprocess.run([*args, *flags, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=16",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    live = dest / "live"
    q.link(dest, [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
                  *(["--test"] if tests else [])], live)
    return live


def exercise(live):
    q.run_tests(live)
    return {path.name:path.read_bytes() for path in sorted(live.glob("*.jsonl"))}
