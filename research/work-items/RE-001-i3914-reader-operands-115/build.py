"""RE-001 #3914. Build just the four corrected name probes used for L1 readers."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NAMES = HERE.parent / "RE-001-node115-five-record-names"
H = runpy.run_path(str(NAMES / "harness.py"))
VENDOR = ROOT / "src/node-runtime/vendor"
JSON = ROOT / "src/global-constants/vendor/serde_json-1.0.152"
TARGET_VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor"
BUILDS = ("global-votes", "trading-state", "p05-second", "wave20")


def build(folder, name, keep_io=False):
    path = folder / name
    objects = folder / (name + ".objects")
    if name not in BUILDS or path.exists():
        raise ValueError("expected a fresh directory and a reader probe")
    objects.mkdir()
    H["stage"](name, path)
    if keep_io:
        if name != "global-votes":
            raise ValueError("the IO probe requires global-votes")
        src = path / "l/src/lib.rs"
        text = src.read_text(encoding="utf-8")
        start = "#[inline(never)]\npub fn exercise_all(b: &[u8]) {"
        if text.count(start) != 1:
            raise ValueError("exercise entry")
        visitor = (HERE / "keep_io.rs").read_text(encoding="utf-8")
        use = "\n    let _ = std::hint::black_box(rmp_serde::Deserializer::from_read_ref(b).deserialize_any(KeepIo));"
        src.write_text(text.replace(start, visitor + start + use), encoding="utf-8")
    vendor = {"serde_core": VENDOR / "serde_core-1.0.229"}
    if name == "global-votes":
        vendor["rmp-serde"] = VENDOR / "rmp-serde-1.3.0"
    elif name == "wave20":
        home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        vendor["serde_core"], = (home / "registry/src").glob("index.crates.io-*/serde_core-1.0.229")
    else:
        vendor["serde_json"] = JSON
        for file in path.rglob("Cargo.toml"):
            text = file.read_text(encoding="utf-8").replace(str(VENDOR / "serde_json-1.0.154"), str(JSON))
            file.write_text(text.replace('"=1.0.154"', '"=1.0.152"'), encoding="utf-8")
        lock = path / "Cargo.lock"
        old = 'name = "serde_json"\nversion = "1.0.154"'
        if lock.read_text(encoding="utf-8").count(old) != 1:
            raise ValueError("expected the vendored JSON lock entry")
        lock.write_text(lock.read_text(encoding="utf-8").replace(old, old.replace("154", "152")), encoding="utf-8")
    target = path / "target"
    flags = ["-C", "linker=" + str(NAMES / "keep.sh"), "--cap-lints", "allow",
             "--remap-path-prefix=" + str(Path.home()) + "=~"]
    flags += [f"--remap-path-prefix={src}={TARGET_VENDOR}/{crate}" for crate, src in vendor.items()]
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0", KEEP=str(objects),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    triple = H["TRIPLE"]
    subprocess.run(["cargo", "+1.95.0", "--config", f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
                    "build", "--release", "--offline", "--locked", "--target", triple,
                    "--manifest-path", str(path / "Cargo.toml"), *H["BUILDS"][name][1]],
                   check=True, env=env)
    shutil.rmtree(target)
    print(name, len(list(objects.iterdir())), "objects", flush=True)


if __name__ == "__main__":
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(exist_ok=True)
    for name in sys.argv[2:] or BUILDS:
        if name == "global-votes-pointer":
            build(folder, "global-votes", keep_io=True)
        else:
            build(folder, name)
