"""Build the archive probe with the offline query harness and pinned hex formatter."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib

import compiler

HERE, ROOT, q = compiler.HERE, compiler.ROOT, compiler.q
EVM = ROOT / "research/work-items/RE-011-node115-evm-block-writers/harness"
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
    """Use only the formatter, byte storage and OnceCell sources."""
    dest = out / "reference"
    dest.mkdir()
    vendor = ROOT / "src/node115-db/vendor"
    result = ["-Ldependency="+str(dest)]
    for name, edition, src in (
        ("cfg_if", 2018, ROOT / "src/net-utils/vendor/cfg-if-1.0.5"),
        ("cpufeatures", 2018, vendor / "cpufeatures-0.2.17"),
        ("const_hex", 2021, source(dest)),
        ("bytes", 2021, ROOT / "src/net-utils/vendor/bytes-1.12.2"),
        ("once_cell", 2021, vendor / "once_cell-1.21.4"),
    ):
        path = dest / ("lib"+name+".rlib")
        extra = ['--cfg', 'feature="std"', '--cfg', 'feature="alloc"', *result] if name == "const_hex" else []
        if name in ("bytes", "once_cell"):
            extra = ["--cfg", 'feature="std"']
        if name == "once_cell":
            extra.extend(["--cfg", 'feature="alloc"', "--cfg", 'feature="race"'])
        subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", "-Copt-level=3", "-Clinker-plugin-lto",
                        "-Coverflow-checks=yes", "--crate-name="+name, f"--edition={edition}", *extra,
                        "-o", path, src / "src/lib.rs"], cwd=dest, check=True)
        result.extend(["--extern", name+"="+str(path)])
    return result[:1]+result[-6:]


def link(probe, libs, dest, *, projected=True, tests=True, alias=True, renamed=False):
    dest.mkdir()
    shutil.copytree(probe / "node/src", dest / "src")
    root = dest / "src/lib.rs"
    root.write_text(root.read_text()+"\npub mod diag;\n")
    payload = (HERE / "payload.rs").read_text()
    if renamed:
        payload = compiler.tools.replace_once(payload, '"blockNumber",', '"blockNumbeX",')
    model = (HERE / "lines.rs").read_text()
    if tests:
        payload += '\n#[path="payload_test.rs"]\npub mod cases;\n'
        model += '\n#[path="row_test.rs"]\npub mod cases;\n'
        shutil.copyfile(HERE / "payload_test.rs", dest / "payload_test.rs")
        shutil.copyfile(HERE / "row_test.rs", dest / "src/row_test.rs")
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (probe / "hl/src/main.rs").read_text()
        (dest / "main.rs").write_text(compiler.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"))
    (dest / "payload.rs").write_text(payload)
    (dest / "src/diag.rs").write_text(model)
    # Keep the unstable experiment local to the private probe. The #115
    # line writer and inner record use different alias metadata.
    environment = dict(os.environ, RUSTC_BOOTSTRAP="1")
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1",
            *(["--cfg", "projected"] if projected else []),
            "-Zunstable-options", "-Csymbol-mangling-version=legacy"]
    emit = ["--crate-type=rlib", "-Ccodegen-units=16", "-Clinker-plugin-lto"]
    flags = ["-Zmutable-noalias=no"] if projected and alias else []
    subprocess.run([*args, *flags, "--crate-name=payload", *emit, "payload.rs"],
                   cwd=dest, env=environment, check=True)
    args += ["-Ldependency="+str(dest), "--extern", "payload=libpayload.rlib"]
    subprocess.run([*args, "--crate-name=node", *emit, "src/lib.rs"],
                   cwd=dest, env=environment, check=True)
    live = dest / "live"
    live.mkdir()
    subprocess.run([*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
                    *(["--test"] if tests else []), "--out-dir", live, "main.rs"],
                   cwd=dest, env=environment, check=True)
    return live


def exercise(live):
    q.run_tests(live)
    return {name:(live / (name+".jsonl")).read_bytes() for name in ("block","height","transaction","clock")}
