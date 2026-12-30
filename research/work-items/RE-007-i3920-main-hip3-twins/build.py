"""RE-007 #3920. Compile the joint MessagePack and JSON probe on Linux x86-64."""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
SINGLE = HERE.parent / "RE-007-i3920-main-hip3-single"
RECIPE = runpy.run_path(str(SINGLE / "build.py"))
ROOT, HARNESS, VENDOR = RECIPE["ROOT"], RECIPE["HARNESS"], RECIPE["VENDOR"]
once, adapt_reader = RECIPE["once"], RECIPE["adapt_reader"]
NODE, PATH_PREFIX = RECIPE["NODE"], RECIPE["PATH_PREFIX"]


def build(dest, units, control, forwarded, inline_control):
    # The generator only writes under dest. The locked batch-10 harness and
    # vendored license files are left untouched in the source tree.
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as capture:
        if hashlib.file_digest(capture, "sha256").hexdigest() != NODE:
            raise ValueError("wrong node #115 digest")
    dest.mkdir(parents=True)
    harness, core, reader, search = (dest / k for k in ("harness", "serde_core", "serde_json", "memchr"))
    shutil.copytree(HARNESS, harness)
    shutil.copytree(VENDOR / "serde_core-1.0.229", core)
    shutil.copytree(ROOT / "src/global-constants/vendor/serde_json-1.0.152", reader)
    shutil.copytree(VENDOR / "memchr-2.8.3", search)
    # Core and JSON source probes use standard Cargo path overrides.
    for name in ("Cargo.toml", "l/Cargo.toml", "Cargo.lock"):
        path = harness / name
        text = once(path.read_text(encoding="utf-8"), "1.0.154", "1.0.152")
        path.write_text(text.replace("../../../../src/", str(ROOT) + "/src/"), encoding="utf-8")
    path = harness / "b/Cargo.toml"
    path.write_text(once(path.read_text(encoding="utf-8"), 'tikv-jemallocator = "=0.6.0"',
                         'tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }'), encoding="utf-8")
    path = harness / "l/src/dex.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), "    run_json(b);", """    run_json(b);
    std::hint::black_box(core::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));
    use serde_json::de::{SliceRead, Read};
    let mut raw = Vec::new();
    drop(std::hint::black_box(SliceRead::new(b).parse_str_raw(&mut raw)));"""), encoding="utf-8")
    path = core / "src/de/impls.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), "(T), Box<T>, Box::new", "(T), Box<T>, decode_box")
                    + "\n" + (SINGLE / "box.rs").read_text(encoding="utf-8"), encoding="utf-8")
    path = search / "src/arch/generic/memchr.rs"
    path.write_text(once(path.read_text(encoding="utf-8"), """    if idx >= haystack.len() {
        core::hint::unreachable_unchecked();
    }
""", ""), encoding="utf-8")
    adapt_reader(reader)
    rmp = VENDOR / "rmp-serde-1.3.0"
    if not forwarded:
        copy = dest / "rmp-serde"
        shutil.copytree(rmp, copy)
        rmp = copy
        path = rmp / "src/decode.rs"
        data = path.read_text(encoding="utf-8")
        signature = "    fn deserialize_option<V>(self, visitor: V)"
        if inline_control:
            data = once(data, signature, "    #[inline(always)] " + signature.lstrip())
        else:
            # Match take_or_read_marker for this method only. The std RmpRead
            # implementation reads a one-byte array with Read::read_exact.
            i = data.index(signature)
            j = data.index("    fn deserialize_enum<", i)
            method = once(data[i:j], "        let marker = self.take_or_read_marker()?;", """        let marker = match self.marker.take() {
            Some(marker) => marker,
            None => {
                let mut byte = [0u8];
                self.rd.read_exact(&mut byte).map_err(MarkerReadError)?;
                Marker::from_u8(byte[0])
            }
        };""")
            data = data[:i] + method + data[j:]
        path.write_text(data, encoding="utf-8")
    wrapper = dest / "compile.sh"
    shutil.copyfile(HERE / "compile.sh", wrapper)
    wrapper.chmod(0o700)
    flags = ["-C", "save-temps", "-C", "symbol-mangling-version=v0", "-C",
             f"llvm-args=-import-instr-limit={75 if inline_control else 70}"]
    for path, name in ((core, "serde_core"), (reader, "serde_json"), (rmp, "rmp-serde"),
                       (ROOT / "src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2", "hashbrown-0.15.2")):
        flags.append(f"--remap-path-prefix={path}={PATH_PREFIX}{name}")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(dest), CARGO_HOME=str(dest / "empty"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags), RUSTC_WRAPPER=str(wrapper),
               LIKELY="2000" if control else "9997", UNLIKELY="1" if control else "8")
    args = ["cargo", "+1.95.0", "build", "-p", "alt_state_decode_bin", "--release", "--locked", "--offline",
            "-j2", "--config", f"profile.release.package.alt_state_decode.codegen-units={units}"]
    overrides = [core, reader, search]
    if not forwarded:
        overrides.append(rmp)
    for path in overrides:
        args += ["--config", f'patch.crates-io.{path.name}.path="{path}"']
    subprocess.run(args, cwd=harness, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--units", type=int, choices=(16, 24), required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--control", action="store_true")
    mode.add_argument("--forwarded", action="store_true")
    mode.add_argument("--inline-control", action="store_true")
    opts = parser.parse_args()
    build(opts.directory.resolve(), opts.units, opts.control, opts.forwarded, opts.inline_control)
