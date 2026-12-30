"""RE-001 #3906. Put the two text parsers in one Rust module and compile the grace predicate."""
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
DATE = HERE.with_name("RE-025-i3924-yyyymmdd-date")/"crate"
ADDR = HERE.with_name("RE-011-i3917-address-text")
GRACE = HERE.with_name("RE-001-node115-foundation-start-grace")/"harness"
TRIPLE = "x86_64-unknown-linux-gnu"
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j4", "--quiet", "--release"]
FLAGS = ["-Csave-temps", "-Clinker=true"]
LIMIT = "-Cllvm-args=-import-instr-limit=100"


def run(directory, cmd, **env):
    print(*cmd, flush=True)
    subprocess.run(cmd, cwd=directory, env={**os.environ, "CARGO_INCREMENTAL": "0", **env}, check=True)


def main(out):
    out.mkdir()
    run(out, ["rustc", "+1.95.0", "-Vv"])
    run(DATE, CARGO+["--target", TRIPLE, "--target-dir", out/"date", "--", *FLAGS, "-Ccodegen-units=16"])
    run(ADDR, CARGO+["--lib", "--target-dir", out/"address", "--", *FLAGS, LIMIT])
    deps = out/"date"/TRIPLE/"release/deps"
    alt = out/"address/release/deps"
    args = ["rustc", "+1.95.0", "--target", TRIPLE, "-Copt-level=3", "-Coverflow-checks=on",
            "-Clto=thin", "-Ccodegen-units=16", "--edition=2024", "--crate-name=parsed", LIMIT]
    for path in (deps, alt):
        args.extend(["-L", "dependency="+str(path)])
    for name in ("anyhow", "chrono", "pdate", "primitive_types"):
        path = alt if name == "primitive_types" else deps
        lib, = path.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", name+"="+str(lib)])
    source = (DATE/"src/main.rs").read_text(encoding="utf-8")
    addr = (ADDR/"probe.rs").read_text(encoding="utf-8").replace("//!", "//")
    display = "src/node115-base/src/limited_display.rs"
    addr = addr.replace("../../../"+display, str(HERE.parents[2]/display))
    before, after = source.split("pub mod date {")
    (out/"main.rs").write_text(before+"pub mod date {\n"+addr+after, encoding="utf-8")
    (out/"tests.rs").write_text('include!("main.rs");\n'+(HERE/"boundaries.rs").read_text(encoding="utf-8"), encoding="utf-8")
    run(out, [*args, "--test", "tests.rs", "-o", "tests"])
    run(out, ["./tests", "--test-threads=1"])
    run(out, [*args, *FLAGS, "main.rs"])
    run(GRACE, [*CARGO[:2], "build", *CARGO[3:], "--target", TRIPLE, "--target-dir", out/"grace"],
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
