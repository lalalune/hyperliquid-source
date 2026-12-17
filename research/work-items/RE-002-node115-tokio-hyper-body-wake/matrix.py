"""Optional offline sensitivity check for the Hyper Body probe. Never execute either ELF."""
import argparse
from pathlib import Path
import os
import shutil
import subprocess

import compare as packet

vt = packet.vt
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--build", action="store_true")
args = parser.parse_args()
root = args.directory.resolve()
if args.build:
    assert not root.exists()
    assert subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    shutil.copytree(packet.HERE/"harness", root)
for name in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
    assert (root/name).read_bytes() == (packet.HERE/"harness"/name).read_bytes()
target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
u = 0x2e89980
native = target.body(u)
release = root/"target/release"
for settings in ("3-default", "3-30", "3-40", "3-60", "3-80", "3-120", "3-225", "2-60", "16-60"):
    units, threshold = settings.split("-")
    flags = ["-C", "save-temps", "-C", "codegen-units="+units]
    if threshold != "default":
        flags.append("-Cllvm-args=-inline-cold-callsite-threshold="+threshold)
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "-j2", "--", *flags],
                       cwd=root, env=env, check=True)
        shutil.copyfile(release/"hl_body_probe", root/settings)
    exe = vt.Image(root/settings)
    bins = [f for f in (release/"deps").glob("hl_body_probe-????????????????") if vt.digest(f.read_bytes()) == exe.sha]
    assert bins
    values = set()
    for path in bins:
        objects = vt.objects((release/"deps").glob(path.name+".*.rcgu.o"), packet.classify)
        (obj, code), = [(o, b) for o, b in objects if o["family"] == "Body"]
        v, = [v for v, names in exe.names.items() if obj["symbol"] in names]
        fields = obj["relocations"]
        assert vt.compare(code, exe.body(v), fields)["relocation_qualified"]
        status = "extent-mismatch"
        if len(code) == len(native):
            q = vt.compare(code, native, fields)
            status = "qualified" if q["relocation_qualified"] else "different"
            assert not q["raw_equal"]
        values.add((len(code), vt.digest(code), status))
    value, = values
    if settings == "3-60":
        assert value == (526, vt.digest((packet.HERE/"bodies.bin").read_bytes()), "qualified")
    print(settings, *value)
