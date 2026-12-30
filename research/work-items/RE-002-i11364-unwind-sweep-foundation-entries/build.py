"""RE-001 #3906. Compile independent map witnesses without running the node."""
from pathlib import Path
import runpy
from shutil import copyfile
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MAP = HERE.with_name("RE-001-node115-l1map-")
RUST = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
        "-Copt-level=3", "-Coverflow-checks=on"]
THIN = ["--crate-type=cdylib", "-Clto=thin", "-Csave-temps", "-Clinker=true"]
FLAT = ["-Crelocation-model=pie", "-Clto=off", "-Ccodegen-units=1"]


def packet(name):
    return runpy.run_path(str(MAP.with_name(MAP.name+name)/"census.py"))


def run(d, *args):
    print(d.name, *args, flush=True)
    subprocess.run(args, cwd=d, check=True)


def compile_map(d, units, *flags):
    args = [*RUST, "--crate-name=entry", "entry.rs", *flags]
    if d.name not in ("spot16", "leverage16"):
        run(d, *args, "--test", "-o", "tests")
        run(d, "./tests", "--test-threads=1")
    run(d, *args, *THIN, f"-Ccodegen-units={units}", "-o", "libentry.so")


def oracle(d, duration):
    # Restrict the original early binding to entry(). Other methods now
    # call demote_if_small as well, so a file-wide substitution is unsafe.
    d.mkdir()
    packet("oracle-entries")["source"](d, False)
    path = d/"l1_map.rs"
    signature = "pub fn entry(&mut self, key: K)"
    before, tail = path.read_text(encoding="utf-8").split(signature)
    entry, after = tail.split("\n    }", 1)
    for old, new in [
        ("self.demote_if_small(Self::ENTRY_LIMIT / 2);",
         "let vacant; self.demote_if_small(Self::ENTRY_LIMIT / 2);"),
        ("Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),",
         "Err(idx) => { vacant = VacantEntry::Small { map: rows, idx, key }; Entry::Vacant(vacant) },"),
    ]:
        if entry.count(old) != 1:
            raise ValueError("oracle entry source changed")
        entry = entry.replace(old, new)
    path.write_text(before+signature+entry+"\n    }"+after, encoding="utf-8")
    compile_map(d, 16, *(["--cfg", "duration"] if duration else ["-Cllvm-args=-import-instr-limit=45"]))


def retain(d, leverage, units):
    d.mkdir()
    model = packet("leverage-retain")
    base = model["a"]
    copyfile(base.BASE, d/"l1_map.rs")
    jem = (base.CLEAN/"cleanup.rs").read_text(encoding="utf-8").split("mod jem {\n")[1].split("\n}\n")[0]
    (d/"jem.rs").write_text(jem, encoding="utf-8")
    src = model["SPOT"].read_text(encoding="utf-8")
    if leverage:
        methods = src[src.index("impl<K:"):src.index("#[unsafe(no_mangle)]")]
        src = (model["HERE"]/"leverage.rs").read_text(encoding="utf-8").replace("// MAP_METHODS", methods)
        meta = model["ASSETS"]
        (d/"meta.rs").write_text(meta.read_text(encoding="utf-8").replace("pub enum Leverage", "#[derive(PartialEq)]\npub enum Leverage"), encoding="utf-8")
        part = Path("l1/src/perp_meta.rs")
        (d/part).parent.mkdir(parents=True)
        copyfile(meta.parent/part, d/part)
    (d/"entry.rs").write_text(src, encoding="utf-8")
    compile_map(d, units, *(["--cfg", "outlined"] if leverage else []))


def main(root):
    root.mkdir()
    run(root, *RUST[:2], "-Vv")
    packet("subdeployer-entry")["build"](root/"sub", tests=True)
    vec = packet("vector-entries")
    for name in ("time", "flag"):
        vec["build"](root/name, vec[name.upper()], tests=True)
    for duration in (True, False):
        oracle(root/("duration" if duration else "refs"), duration)
    for units in (8, 16):
        retain(root/f"spot{units}", False, units)
        retain(root/f"leverage{units}", True, units)
    src = HERE.with_name("RE-001-node115-foundation-l1map-entry-wave2")/"crate/src/lib.rs"
    run(root, *RUST[:2], "--edition=2021", *RUST[3:], *FLAT, "--crate-name=foundation_l1map_entry_w2",
        "--crate-type=lib", "--emit=obj", src, "-o", "window.o")
    packet("formatted-entries")["build"](root/"first")
    sampler = packet("sampler")["HERE"].resolve()
    run(root, *RUST, "--crate-type=rlib", sampler/"observer.rs", "-o", "libobserver.rlib")
    args = [*RUST, "--extern", "observer=libobserver.rlib", sampler/"sampler.rs"]
    run(root, *args, "--test", "-o", "tests")
    run(root, "./tests", "--test-threads=1")
    run(root, *args, *FLAT, "--crate-type=lib", "--emit=obj", "-o", "lazy.o")
    for units in (8, 16):
        run(root, *args, "--cfg", "lookup", *THIN, f"-Ccodegen-units={units}", "--out-dir", f"lookup{units}")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
