"""Offline static probe. Only compiler tools run, never the linked output."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-009-i3923-abci-lthash-arc-link")))
import revm
import scan
from revm import c, u, sha, require


def build(p):
    require(p.parent.resolve() == Path("work").resolve(), "bindings require a direct child of work/")
    p.mkdir()
    revm.crates(p)
    for name in ("Cargo.lock", "Cargo.toml"):
        shutil.copy(c.HERE/name, p/name)
    shutil.copy(HERE/"linked.rs", p)
    (p/"allocator.rs").write_text(u.lt.PROBE.read_text(encoding="utf-8").split("use std::io::")[0], encoding="utf-8")
    subprocess.run(c.CARGO.split(), cwd=p, check=True)

    def lib(folder, name):
        path, = (p/folder).glob(f"lib{name}-*.rlib")
        return name+"="+str(path.relative_to(p))

    wave = "w2/target/x86_64-unknown-linux-gnu/release/deps"
    db = "db-target/release/deps"
    search = ["-L", "dependency="+wave, "-L", "dependency=w2/target/release/deps", "-L", "dependency=."]
    blake = lib("target/release/deps", "blake3").split("=")[1]
    last = c.CMD.format(lib=blake, deps="target/release/deps").split() + search
    last.extend(["--extern", "revm_bytecode=librevm_bytecode.rlib"])
    commands = [last]
    scan.COLD = scan.ROWS = True
    scan.ITERATOR = False
    builds = scan.configure(p, commands)
    rows = p/"rows.rs"
    rows.write_text(rows.read_text(encoding="utf-8").replace("derive(Clone)", "derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)"), encoding="utf-8")

    # Use the same serde as the writer for Bytecode and its bit vector.
    lock = tomllib.loads((p/"w2/Cargo.lock").read_text(encoding="utf-8"))
    item, = [v for v in lock["package"] if v["name"] == "bitvec"]
    name = "bitvec-"+item["version"]
    path, = Path.home().glob(f".cargo/registry/cache/index.crates.io-*/{name}.crate")
    require(sha(path.read_bytes()) == item["checksum"], name)
    with tarfile.open(path) as f:
        f.extractall(p, filter="data")
    edition = tomllib.loads((p/name/"Cargo.toml").read_text(encoding="utf-8"))["package"]["edition"]
    flags = ["-O", "-Coverflow-checks=yes", "-Clinker-plugin-lto", "--crate-type=lib"]
    bit = ["rustc", "+1.95.0", "--edition="+edition, *flags, "--crate-name", "bitvec", "--cap-lints=allow"]
    for feature in ("alloc", "serde", "std"):
        bit.extend(["--cfg", f'feature="{feature}"'])
    for dep in item["dependencies"]:
        folder = db if dep == "serde" else wave
        bit.extend(["-L", "dependency="+folder, "--extern", lib(folder, dep)])
    bit.append(name+"/src/lib.rs")
    common = ["rustc", "+1.95.0", "--edition=2021", *flags, "-L", "dependency="+db, *search,
              "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "--extern", lib(db, "serde")]
    commands[:0] = [
        bit,
        common + ["--crate-name", "revm_primitives", "--extern", lib(wave, "once_cell"),
                  "--extern", lib(db, "alloy_primitives"), "revm-primitives-43.0.0/src/lib.rs"],
        common + ["-Copt-level=2", "--crate-name", "revm_bytecode", "--extern", "primitives=librevm_primitives.rlib",
                  "--extern", "bitvec=libbitvec.rlib", "revm-bytecode-43.0.0/src/lib.rs"],
    ]
    for cmd in commands:
        subprocess.run(cmd, cwd=p, check=True)
    inputs = {f: sha((p/f).read_bytes()) for f in ("allocator.rs", "linked.rs", "rows.rs", "rowerror.rs",
                                                  "Cargo.lock", "probe/Cargo.lock", "w2/Cargo.lock")}
    (p/"build.json").write_text(json.dumps(dict(commands=[revm.BUILD.split(), c.CARGO.split(), *builds,
                                                         *commands], inputs=inputs), indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
