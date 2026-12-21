"""Compile the same diagnostic crate into a tested program or a retained application."""
import shutil
import subprocess


def compile_record(p, libs, dest, model, packet, tests, extra):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text()+"\npub mod diag;\n")
    (src / "diag.rs").write_text(model)
    if tests:
        checks = (packet.HERE / "check.rs").read_text()+"\n"+extra.read_text()
        (dest / "main.rs").write_text(checks)
    else:
        main = (p / "hl/src/main.rs").read_text()
        (dest / "main.rs").write_text(packet.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"))
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    subprocess.run([*args, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    return [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
            *(["--test"] if tests else [])]
