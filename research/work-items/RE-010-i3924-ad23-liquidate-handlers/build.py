"""Compile the unmodified #115 Liquidate handler probes and native replay."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT / "research/work-items/RE-010-i3924-ad23-liquidate"
sys.path.insert(0, str(PRIOR))
from compare import COMMON, Function, REMAP, RUST, check, sha, uw

SOURCES = ("handler.rs", "admission.rs", "resolver.rs", "replay.rs",
           "l1/src/dex_registry/clearinghouses.rs", "allocator.rs")
LIB = RUST + COMMON[:3] + ["-Coverflow-checks=yes", "--crate-type=rlib"] + REMAP + ["resolver.rs"]
HANDLER = RUST + COMMON[:3] + ["-Ccodegen-units=8", "-Coverflow-checks=yes",
                              "-Cllvm-args=-phi-node-folding-threshold=0"] + REMAP + [
    "--crate-type=bin", "--emit=obj", "-Clto=thin", "--extern", "resolver=libresolver.rlib"]


def command(args, d, root):
    subprocess.run([s.format(source=d, sysroot=root) for s in args], cwd=d, check=True)


def stage(d, mutation):
    for name in SOURCES:
        path = d / name
        path.parent.mkdir(exist_ok=True, parents=True)
        text = (HERE / name).read_text(encoding="utf-8")
        if mutation and mutation[0] == name:
            check(text.count(mutation[1]) == 1, "source control")
            text = text.replace(*mutation[1:])
        path.write_text(text, encoding="utf-8")


def symbol(objects, obj, index):
    # Resolve named cross-codegen-unit references as in the sibling ChildVault
    # packet. Require a single definition in the final ThinLTO object set.
    _, _, sec, start, size = obj.syms[index]
    if not sec:
        name = obj.symbol(index)
        (obj, sec, start, size), = [
            (unit, part, pos, n) for unit in objects for key, _, part, pos, n in unit.syms
            if part and unit.text(key) == name]
    check(0 < sec < len(obj.sh), "symbol is undefined")
    return obj, sec, start, size


def data_item(objects, obj, index):
    unit, sec, at, size = symbol(objects, obj, index)
    data = unit.section(sec)
    check(at == 0 and size in (0, len(data)), "compiler data extent")
    fields = {}
    for off, (kind, ref, addend) in unit.relocations(sec).items():
        check(kind == 1 and addend == 0, "expected R_X86_64_64")
        name = unit.symbol(ref)
        if len(data) == 24:
            dep, part, base, _ = symbol(objects, unit, ref)
            length = int.from_bytes(data[8:16], "little")
            path = dep.section(part)[base:base+length]
            check(len(path) == length, "truncated Location path")
            name = path.decode()
        fields[str(off)] = name
    return dict(data_hex=data.hex(), fields=fields)


def build(root, route, mutation=None, units=None):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stage(d, mutation)
        args = HANDLER + ["--cfg", route, "handler.rs"]
        if units is not None:
            args[args.index("-Ccodegen-units=8")] = f"-Ccodegen-units={units}"
        command(LIB, d, root)
        command(args, d, root)
        objects = {f: uw.Object(f.read_bytes()) for f in sorted(d.glob("handler*.o"))}
        found = {}
        for f, obj in objects.items():
            for names, sec, pos, size in obj.functions():
                for name in names:
                    if pos == 0 and size == len(obj.section(sec)):
                        found.setdefault(name, []).append(Function(f, obj, name, sec))
        fn, = [v for k, values in found.items() if k.startswith("_ZN7handler9liquidate17h")
               for v in values]
        check(fn.obj.section_name(fn.sec) == ".text."+fn.name, "whole handler STT_FUNC")
        report = dict(command=[LIB, args], source_change=mutation, function=fn.record(),
                      object_sha256=sha(fn.obj.data))
        if not mutation:
            report["data"] = {hex(k): data_item(objects.values(), fn.obj, index)
                              for k, (kind, index, _) in fn.obj.relocations(fn.sec).items() if kind == 2}
        unique = {k: v[0] for k, v in found.items() if len(v) == 1}
        return fn, unique, report


def replay(root, route, vectors, mutation=None, failed=None):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stage(d, mutation)
        (d / "vectors.tsv").write_text(vectors, encoding="utf-8")
        args = RUST + COMMON[:-1] + REMAP + ["--test", "--cfg", route, "-o", "replay", "handler.rs"]
        command(args, d, root)
        cmd = ["./replay", "--nocapture", "--test-threads=1"]
        proc = subprocess.run(cmd, cwd=d, capture_output=True, text=True)
        text = proc.stdout + proc.stderr
        if failed:
            check(proc.returncode != 0 and "FAILED" in text and failed in text,
                  f"unexpected Rust control result {failed}\n{text}")
            print(route, "rejected Rust change", failed)
        else:
            msg = f"matched {len(vectors.splitlines())-1} target vectors, state shift "
            msg += "0xb70" if route == "recording" else "0x0"
            check(proc.returncode == 0 and msg in text, text)
            print(route, msg)
        return dict(route=route, build=args, run=cmd, source_change=mutation,
                    rejected_case=failed, exit=proc.returncode)
