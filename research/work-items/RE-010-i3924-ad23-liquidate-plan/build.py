"""Build normal compiler archives and extract the unmodified Liquidate::prepare object."""
import sys
import tempfile
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-010-i3924-ad23-liquidate"
sys.path.insert(0, str(PRIOR))
from compare import RUST, REMAP, COMMON, Function, check, sha, uw

LIB = RUST + COMMON[:3] + ["-Coverflow-checks=yes", "--crate-type=rlib", "-Ccodegen-units=256"]
STATIC = RUST + COMMON[:-1] + ["-Cllvm-args=-inline-threshold=180",
                              "-Cllvm-args=-import-instr-limit=85", "--crate-type=staticlib",
                              "-Csave-temps", "-Clto=thin", "--emit=link", "--extern",
                              "resolver=libresolver.rlib"]
COMMANDS = [LIB + REMAP + ["resolver.rs"], STATIC + REMAP + ["handler.rs"]]
ARMS = """            Self::Tree(t) => OwnedRows::Tree(t.into_iter()),
            Self::Ring(r) => OwnedRows::Ring(r.into_iter()),"""
ALTERNATIVES = {
    "ring_first": (ARMS, "\n".join(reversed(ARMS.splitlines()))),
    "literal": ("let mut out = Prepared::new(default);",
                "let mut out = Prepared { by_asset: Map::empty(), liquidators: vec![default], default };"),
}
SOURCES = ("resolver.rs", "handler.rs", "allocator.rs", "replay.rs")


def stage(d, mutation=None):
    for name in SOURCES:
        text = (HERE / name).read_text(encoding="utf-8")
        if mutation and name == "resolver.rs":
            check(text.count(mutation[0]) == 1, "nonunique source mutation")
            text = text.replace(*mutation)
        (d / name).write_text(text, encoding="utf-8")


def build(root, mutation=None):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stage(d, mutation)
        for args in COMMANDS:
            subprocess.run([s.format(source=d, sysroot=root) for s in args], cwd=d, check=True)
        # Saved final per-codegen-unit objects. The archive also carries the
        # standard library, which has many unrelated instantiations.
        found = {}
        for f in sorted(d.glob("handler.resolver.*.rcgu.o.rcgu.o")):
            obj = uw.Object(f.read_bytes())
            for names, sec, pos, size in obj.functions():
                for name in names:
                    if pos == 0 and size == len(obj.section(sec)):
                        check(name not in found, "duplicate helper definition")
                        found[name] = Function(f, obj, name, sec)
        fn, = [v for k, v in found.items() if k.startswith("_ZN8resolver7prepare17h")]
        check(fn.obj.section_name(fn.sec) == ".text."+fn.name, "prepare symbol range")
        report = dict(command=COMMANDS, source_change=mutation, function=fn.record(),
                      object_sha256=sha(fn.obj.data))
        return fn, found, report


def replay(root, vectors, mutation=None, failed=None):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stage(d, mutation)
        (d / "vectors.tsv").write_text(vectors, encoding="utf-8")
        args = RUST + COMMON[:-1] + ["--test", "-o", "replay"] + REMAP + ["resolver.rs"]
        subprocess.run([s.format(source=d, sysroot=root) for s in args], cwd=d, check=True)
        cmd = ["./replay", "--nocapture", "--test-threads=1"]
        proc = subprocess.run(cmd, cwd=d, capture_output=True, text=True)
        text = proc.stdout + proc.stderr
        if failed:
            check(proc.returncode != 0 and "FAILED" in text and failed in text,
                  f"wrong source passed or wrong case {failed}\n{text}")
            print("rejected Rust change", failed)
        else:
            check(proc.returncode == 0 and "matched 486 Rust plan evaluations" in text, text)
            print("matched 486 Rust plan evaluations")
        return dict(build=args, run=cmd, source_change=mutation,
                    rejected_case=failed, exit=proc.returncode)
