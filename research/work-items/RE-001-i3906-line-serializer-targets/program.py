"""Compile stock, projected and wrong-label controls with the same checked-in libraries."""
from pathlib import Path
import shutil
import subprocess
import compiler

HERE, ROOT, q = compiler.HERE, compiler.ROOT, compiler.q
QUORUM = ROOT / "src/node115-digest-reference-handoff"
REPLICA = ROOT / "src/node115-replica-response-json"


def references(out):
    """Build the existing library interfaces used as independent output oracles."""
    dest = out / "reference"
    dest.mkdir()
    args = ["rustc", "+1.95.0", "--crate-type=rlib", "-Copt-level=3", "-Clinker-plugin-lto",
            "-Coverflow-checks=yes"]
    result = ["-Ldependency="+str(dest)]
    for name, edition, src in (("handoff", 2024, QUORUM / "lib.rs"),
                               ("quorum_reference", 2024, QUORUM / "quorum-line/src/lib.rs"),
                               ("replica_reference", 2021, REPLICA / "src/lib.rs")):
        path = dest / ("lib"+name+".rlib")
        deps = (["--extern", "node115_digest_reference_handoff="+str(dest / "libhandoff.rlib")]
                if name == "quorum_reference" else [])
        subprocess.run([*args, "--crate-name="+name, f"--edition={edition}", *deps,
                        "-o", path, src], cwd=dest, check=True)
        result.extend(["--extern", name+"="+str(path)])
    return result


def link(p, libs, dest, tests=(), *, prepared=True, wrong=False):
    dest.mkdir()
    shutil.copytree(p / "node/src", dest / "src")
    source = dest / "src/lib.rs"
    source.write_text(source.read_text()+"\npub mod diag;\n")
    code = (HERE / "records.rs").read_text()
    if wrong:
        code = compiler.tools.replace_once(code, 'row.serialize_field("d",', 'row.serialize_field("x",')
    (dest / "src/diag.rs").write_text(code)
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text()
        (dest / "main.rs").write_text(compiler.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"))
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    flags = ["--cfg", "projected"] if prepared else []
    subprocess.run([*args, *flags, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=5",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    live = dest / "live"
    q.link(dest, [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
                  *(["--test", *tests] if tests else [])], live)
    return live


def exercise(live):
    q.run_tests(live)
    return {name:(live / (name+".jsonl")).read_bytes() for name in ("heights", "replica")}
