"""Build Rust objects offline. The only executable is the synthetic test program."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def extract(obj, section):
    fields, symbols = [], []
    for pos, (kind, idx, addend) in sorted(obj.relocations(section).items()):
        fields.append(dict(offset=pos, kind=kind, addend=addend))
        symbol = obj.symbol(idx).split("17h")[0]
        symbols.append("anon." if kind == 2 and "anon." in symbol else symbol)
    frame = json.loads(json.dumps(obj.frame(section, 0), default=bytes.hex))
    return obj.section(section), dict(fields=fields, symbols=symbols, frame=frame)


def build(uc, control=False):
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        shutil.copyfile(HERE.parent / "RE-010-i3924-ad23-liquidate-handlers/allocator.rs",
                        work / "allocator.rs")
        text = (HERE / "probe.rs").read_text()
        if control:
            if text.count("saturating_add(2)") != 1:
                raise ValueError("round control")
            text = text.replace("saturating_add(2)", "saturating_add(1)")
        (work / "probe.rs").write_text(text)
        shutil.copyfile(HERE / "rows.rs", work / "rows.rs")
        flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
                 "-O", "-Coverflow-checks=yes", "-Cembed-bitcode=yes"]
        subprocess.run([*flags, "--crate-type=rlib", "rows.rs", "-o", "librows.rlib"],
                       cwd=work, check=True)
        subprocess.run([*flags, "-Clto=thin", "-Csave-temps", "-Ccodegen-units=16", "--emit=obj",
                        "--crate-type=bin", "--extern", "rows=librows.rlib", "probe.rs"], cwd=work, check=True)
        matches = []
        for path in work.glob("*.o"):
            obj = uc.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                if not any("8assemble17" in n for n in names):
                    continue
                if pos or size != len(obj.section(sec)):
                    raise ValueError("partial symbol")
                matches.append(extract(obj, sec))
        result, = matches
        return result


def test_model():
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        cmd = ["rustc", "+1.95.0", "--edition=2021"]
        subprocess.run([*cmd, "--crate-type=rlib", HERE / "rows.rs", "-o", "librows.rlib"],
                       cwd=work, check=True)
        subprocess.run([*cmd, "--test", HERE / "probe.rs", "--extern", "rows=librows.rlib",
                        "-o", "synthetic"], cwd=work, check=True)
        subprocess.run([work / "synthetic", "--test-threads=1"], check=True)
