"""Build the isolated candidate twice and compile six controlled variants.

This file and compile.sh take no node input. No generated dylib is loaded.
"""
from pathlib import Path
import argparse
import hashlib
import os
import subprocess

HERE = Path(__file__).resolve().parent
SRC = (HERE / "build_mode.rs").read_text()
PEER = "\n#[inline(never)]\npub fn has_stderr_redirect"
IMP = "    std::hint::black_box(has_stderr_redirect);\n"


def variants():
    if SRC.count(PEER) != 1 or SRC.count(IMP) != 1:
        raise ValueError("missing contextual helper")
    alone = SRC.split(PEER)[0].replace(IMP, "")
    yield "a", 190, SRC
    yield "b", 190, SRC
    yield "prior_context", 100, alone
    yield "second_needle", 100, SRC
    yield "import_only", 190, alone
    yield "open_range", 190, SRC.replace("..arg.len()", "..")
    yield "case_change", 190, SRC.replace("/cham/", "/Cham/")
    yield "shift_lines", 190, "\n" + SRC


def run(root):
    root.mkdir(parents=True, exist_ok=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    for name, limit, source in variants():
        d = root / name
        d.mkdir()
        source_path = d / "input.rs"
        source_path.write_text(source)
        print(f"{name} source={hashlib.sha256(source.encode()).hexdigest()} import={limit}", flush=True)
        subprocess.run(["bash", str(HERE / "compile.sh"), str(d)], check=True,
                       env=dict(os.environ, SOURCE=str(source_path), LIMIT=str(limit)))
        # Keep only compiler STT_FUNC objects and linked output. Bitcode of
        # unrelated sysroot modules is large and carries no extra evidence.
        for p in sorted(d.iterdir()):
            if p.is_file() and p.name != "libprobe.so" and not p.match("probe.libbase.*.rcgu.o.rcgu.o"):
                p.unlink()
        print(f"{name} linked={hashlib.sha256((d / 'libprobe.so').read_bytes()).hexdigest()}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output.resolve())
