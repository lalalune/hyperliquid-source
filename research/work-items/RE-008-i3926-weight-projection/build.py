"""Compile the ordered weight transformation to an unlinked Linux object."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def extract(obj, sec):
    fields = []
    symbols = []
    for offset, (kind, index, addend) in sorted(obj.relocations(sec).items()):
        fields.append(dict(offset=offset, kind=kind, addend=addend))
        symbols.append(obj.symbol(index))
    frame = json.loads(json.dumps(obj.frame(sec, 0), default=bytes.hex))
    return obj.section(sec), dict(fields=fields, symbols=symbols, frame=frame)


def build(uc, control=False):
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        src = (HERE / "probe.rs").read_text()
        if control:
            if src.count("saturating_mul(3)") != 1:
                raise ValueError("multiplier control")
            src = src.replace("saturating_mul(3)", "saturating_mul(2)")
        (folder / "probe.rs").write_text(src)
        shutil.copyfile(HERE.parent / "RE-010-i3924-ad23-liquidate-handlers/allocator.rs",
                        folder / "allocator.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
                        "-O", "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Clto=thin",
                        "-Csave-temps", "-Ccodegen-units=16", "--emit=obj", "--crate-type=bin",
                        "probe.rs"], cwd=folder, check=True)
        matches = []
        for path in folder.glob("probe.*.o"):
            obj = uc.Object(path.read_bytes())
            for names, sec, pos, length in obj.functions():
                if not any("SpecFromIterNested" in n and "9from_iter17" in n for n in names):
                    continue
                if pos or length != len(obj.section(sec)):
                    raise ValueError("incomplete compiler symbol")
                matches.append(extract(obj, sec))
        result, = matches
        return result


def test_model():
    with tempfile.TemporaryDirectory() as name:
        model = Path(name) / "synthetic"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", HERE / "probe.rs",
                        "-o", model], check=True)
        subprocess.run([model, "--test-threads=1"], check=True)
