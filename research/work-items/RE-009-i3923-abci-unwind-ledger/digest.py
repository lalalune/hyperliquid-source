"""Rebuild the linked L1 digest caller using the vendored dependency sources."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from ledger import HERE, ITEMS, LINKED_DIGEST, ROOT, digest_source, require, uc
from orders import recover_object


def build(folder, out, *, neighbor=False):
    h = out / "harness"
    shutil.copytree(folder / "harness", h, ignore=shutil.ignore_patterns("Cargo.lock"))
    vendor = ITEMS / "RE-009-i3923-abci-dec24-lthash-tables/vendor"
    lib = out / "blake3"
    lib.mkdir()
    shutil.copytree(vendor / "blake3-1.7.0/src", lib / "src")
    manifest = (vendor / "blake3-1.7.0/Cargo.toml").read_text(encoding="utf-8")
    deps = manifest[manifest.index("[dependencies.arrayref]"):manifest.index("[dependencies.digest]")]
    (lib / "Cargo.toml").write_text('[package]\nname="blake3"\nversion="1.7.0"\nedition="2021"\n'
                                    '[features]\ndefault=["std"]\nstd=[]\n' + deps, encoding="utf-8")
    # The tables packet supplies these x86-64 cfgs. The probe stops before the native link.
    cfgs = ("blake3_sse2_ffi", "blake3_sse41_ffi", "blake3_avx2_ffi", "blake3_avx512_ffi")
    (lib / "build.rs").write_text("fn main() {\n" + "".join(
        f'    println!("cargo:rustc-cfg={cfg}");\n' for cfg in cfgs) + "}\n", encoding="utf-8")
    with (h / "Cargo.toml").open("a") as manifest:
        manifest.write("\n[patch.crates-io]\n")
        for path in (vendor / "arrayvec-0.7.8", vendor / "constant_time_eq-0.3.1",
                     ITEMS / "RE-009-i3910-b-writer-native/vendor/arrayref-0.3.9",
                     ROOT / "src/net-utils/vendor/cfg-if-1.0.5", ROOT / "src/node115-base/vendor/chrono-0.4.38",
                     ROOT / "src/node-runtime/vendor/num-traits-0.2.19", ROOT / "src/node-runtime/vendor/autocfg-1.5.1", lib):
            manifest.write(f'{path.name.rsplit("-", 1)[0]} = {{ path = "{path}" }}\n')
    if neighbor:
        src = h / "src/main.rs"
        code = src.read_text(encoding="utf-8")
        require(code.count("fn main() {") == 1, "digest main")
        src.write_text(code.replace("fn main() {", "fn main() {\n    std::hint::black_box(next_height as fn(u64) -> u64);")
                       + "\n#[inline(never)]\nfn next_height(n: u64) -> u64 { n.saturating_add(1) }\n", encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--target-dir", out / "target",
                    "-p", "linked_digest", "--", "-Csave-temps", "-Csymbol-mangling-version=v0",
                    "-Clinker=true", "-Ccodegen-units=16"], cwd=h, env=dict(os.environ, CARGO_INCREMENTAL="0"), check=True)
    return out / "target/release/deps"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    folder = ITEMS / LINKED_DIGEST
    target = uc.load_target()
    source, _ = digest_source()
    with tempfile.TemporaryDirectory() as tmp:
        directory = build(folder, Path(tmp))
        row = recover_object(folder, source["start"], target, directory, source)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=[row]), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "digest.json").read_text(encoding="utf-8"), "digest replay")


if __name__ == "__main__":
    main()
