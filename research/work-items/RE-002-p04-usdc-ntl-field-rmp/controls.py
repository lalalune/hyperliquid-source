"""Control builds for RE-002-p04-usdc-ntl-field-rmp (prints the size of the usdc_ntl_scale field writer).

control 0: the committed harness unchanged
control 1: the filler module removed (lib.rs and main.rs without it)
Each copy is built in CARGO_TARGET_DIR/<control> from a copy of harness/ placed next to it.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
KEY = re.compile(re.escape(b"usdc_ntl"))  # the first movabs immediate, stored little-endian


def writer_sizes(binary):
    out = subprocess.run(["nm", "-S", str(binary)], capture_output=True, text=True, check=True).stdout
    data = binary.read_bytes()
    text = subprocess.run(["readelf", "-SW", str(binary)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)", text)
    va, off = int(m.group(1), 16), int(m.group(2), 16)
    sizes = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and "15serialize_field" in p[3] and "SerializeStruct" in p[3]:
            a, n = int(p[0], 16), int(p[1], 16)
            if KEY.search(data[a - va + off:a - va + off + n]):
                sizes.append(n)
    return sorted(sizes)


def build(name, edit):
    base = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "work/p04-usdc-ntl-field-controls"))
    work = HERE / ("control-" + name)
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(HERE / "harness", work, ignore=shutil.ignore_patterns("target"))
    try:
        edit(work)
        env = dict(os.environ, CARGO_TARGET_DIR=str(base / name))
        subprocess.check_call(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target",
                               "x86_64-unknown-linux-gnu", "--manifest-path", str(work / "Cargo.toml")], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return writer_sizes(base / name / "x86_64-unknown-linux-gnu/release/hl_p04_usdc_ntl_field")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def no_filler(work):
    (work / "src/lib.rs").write_text((work / "src/lib.rs").read_text(encoding="utf-8").replace("pub mod filler;\n", ""), encoding="utf-8")
    (work / "src/main.rs").write_text((work / "src/main.rs").read_text(encoding="utf-8").replace("    hl_p04_usdc_ntl_field::filler::run();\n", ""), encoding="utf-8")
    (work / "src/filler.rs").unlink()


if __name__ == "__main__":
    for name, edit in [("0-harness", lambda w: None), ("1-no-filler", no_filler)]:
        print(name, "usdc_ntl_scale writer sizes:", build(name, edit))
        sys.stdout.flush()
