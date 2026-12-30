"""Compile the Locus boundary offline and expose its actual ELF symbol edges."""
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items").resolve()
sys.path.insert(0, str(BASE / "RE-009-node115-abci-root-array2048"))
import check_array as a
from check_array import require, sha, uw

RAYON = BASE / "RE-002-node115-abci-rayon-joins"
DB = Path("src/node115-db/src")
WRITER = BASE / "RE-009-node115-abci-root-node-drop/probe.rs"
CAPTURES = BASE / "RE-009-node115-locus-context-root-captures/captures.tsv"
SOURCES = [HERE / name for name in ["parallel.rs", "nested.rs", "fields.tsv", "tests.rs"]]
SOURCES.extend([DB / "root_dispatch.rs", DB / "snapshot_root.rs", CAPTURES])
FLAGS = ["--edition=2024", "-Coverflow-checks=true", "-Cllvm-args=-threads=1"]
MODELS = {
    "fields": ["--crate-type=lib", "--emit=obj", "-Ccodegen-units=1", "-Cllvm-args=-inline-threshold=0"],
    "rayon": ["--crate-type=staticlib", "-Csave-temps", "-Ccodegen-units=16", "-Clto=thin"],
}


@dataclass
class Function:
    elf: object
    section: int
    position: int
    length: int

    @cached_property
    def code(self):
        return self.elf.body(self.section, self.position, self.length)[0]

    @cached_property
    def relocations(self):
        return {k-self.position: row for k, row in sorted(self.elf.relocations(self.section).items())
                if self.position <= k < self.position+self.length}

    def symbol(self, offset):
        return self.elf.symbol(self.relocations[offset][1])

    def fields(self):
        return [dict(offset=k, width=4, kind=kind, addend=add)
                for k, (kind, _, add) in self.relocations.items()]

    def frame(self):
        return self.elf.frame(self.section, self.position)


def functions(paths):
    result = {}
    duplicates = set()
    for path in paths:
        obj = uw.Object(path.read_bytes())
        for names, section, pos, length in obj.functions():
            fn = Function(obj, section, pos, length)
            for name in names:
                if name in result:
                    duplicates.add(name)
                result[name] = fn
    # An ambiguous local symbol cannot witness a cross-unit edge.
    return {k:v for k,v in result.items() if k not in duplicates}


def prepare(root):
    subprocess.run(["cargo", "+1.95.0", "build", "-j1", "--offline", "--locked", "--quiet",
                    "--release", "-p", "rayon", "--manifest-path", RAYON / "Cargo.toml",
                    "--target-dir", root / "deps"], check=True)
    deps = root / "deps/release/deps"
    rayon, = deps.glob("librayon-*.rlib")
    return ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}", "--extern", f"rayon={rayon}"]


def inputs():
    return {p.name: sha(p.read_bytes()) for p in SOURCES + [
        WRITER, RAYON / "Cargo.toml", RAYON / "Cargo.lock",
        Path("src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/iter/zip.rs")
    ]}


def compile_model(root, cmd, profile, *, omit=False, swapped=False):
    out = root / (profile + ("-one" if omit else "") + ("-swap" if swapped else ""))
    out.mkdir()
    for path in SOURCES:
        shutil.copyfile(path, out / path.name)
    source = WRITER.read_text(encoding="utf-8").split("pub enum Node {")[0]
    (out / "layout.rs").write_text(source + """
#[cfg(test)]
pub fn blank() -> Sink { Sink { _head: [0; 18], open: 0, _tail: [0; 441] } }
""", encoding="utf-8")
    if profile == "tests":
        for opt in ["0", "3"]:
            subprocess.run([*cmd, "--test", "-Ccodegen-units=1", "-Clto=thin", "-Copt-level="+opt,
                            "parallel.rs"], cwd=out, check=True)
            result = subprocess.check_output(["./parallel", "--test-threads=1"], cwd=out, text=True)
            require("typed_capture_visits_and_retries ... ok" in result, result)
            print("Rust O"+opt, result.split("test result: ")[1].split("; finished")[0])
        return
    if swapped:
        # Exchange equal-size same-type inputs. The count and all descriptors survive.
        path = out / "nested.rs"
        code = path.read_text(encoding="utf-8")
        order = "    next_oid,\n    next_lid,"
        require(code.count(order) == 1, "swap marker")
        path.write_text(code.replace(order, "    next_lid,\n    next_oid,"), encoding="utf-8")
    subprocess.run([*cmd, "--crate-name=parallel", "-O", *MODELS[profile],
                    *(["--cfg=omit_root"] if omit else []), "parallel.rs"], cwd=out, check=True)
    if profile == "fields":
        return functions([out / "parallel.o"])
    files = sorted(out.glob("parallel.parallel.*.rcgu.o")) + sorted(out.glob("parallel.rayon_core-*.rcgu.o"))
    return functions(files)
