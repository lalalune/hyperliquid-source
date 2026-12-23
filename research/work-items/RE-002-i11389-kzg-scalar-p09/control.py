"""Controls for the build settings of the harness.

Each control copies the harness to DIR/<name>/harness (repository-relative paths made absolute), changes one
setting, builds it with the flags of rebuild.py and prints how many targets of rebuild.EXPECT an equal compiled
body (outside relocations) reaches, and the sizes of the compiled functions.
  cgu16:   no codegen-units = 256 in the release profile (cargo default, 16 units).
  zero192: zeroize 1.9.2 from the registry instead of the vendored 1.8.2 (the version cargo resolves today).
"""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("kzg_scalar_rebuild", HERE / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def run(base, name):
    out = base / name
    rebuild.require(not out.exists(), str(out) + " must not exist")
    shutil.copytree(HERE / "harness", out / "harness", ignore=shutil.ignore_patterns("target"))
    manifest = out / "harness/Cargo.toml"
    text = manifest.read_text().replace(chr(34) + "vendor/", chr(34) + str(HERE) + "/harness/vendor/")
    if name == "cgu16":
        text = text.replace("codegen-units = 256\n", "")
    if name == "zero192":
        text = text[:text.index("[patch.crates-io]")]
        lock = out / "harness/Cargo.lock"
        lock.write_text(lock.read_text().replace('name = "zeroize"\nversion = "1.8.2"\n',
                        'name = "zeroize"\nversion = "1.9.2"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
                        'checksum = "85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa"\n'))
    manifest.write_text(text)
    rebuild.HERE = out
    image = rebuild.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    objects = rebuild.build(out / "target", False)
    sizes = sorted((rebuild.clean(n), len(b)) for n, (b, _) in objects.functions.items() if rebuild.relevant(n))
    found = rebuild.search(image, objects, set())
    print(name, "equal targets", len(found), "of", len(rebuild.EXPECT), "compiled", sizes)


def main():
    for name in sys.argv[2:] or ("cgu16", "zero192"):
        run(Path(sys.argv[1]), name)


if __name__ == "__main__":
    main()
