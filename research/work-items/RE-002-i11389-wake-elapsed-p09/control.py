"""Control for the build device of the harness.

cgu16: the harness without the codegen-units = 256 setting of package wake_elapsed (cargo default, 16).
It copies the harness to DIR/cgu16/harness (repository-relative patch paths made absolute), builds it with the
flags of rebuild.py and prints how many targets of rebuild.EXPECT an equal compiled body (outside relocations) reaches.
"""
import importlib.util
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("wake_elapsed_rebuild", HERE / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def main():
    out = Path(sys.argv[1]) / "cgu16"
    rebuild.require(not out.exists(), str(out) + " must not exist")
    shutil.copytree(HERE / "harness", out / "harness", ignore=shutil.ignore_patterns("target"))
    manifest = out / "harness/Cargo.toml"
    text = manifest.read_text(encoding="utf-8").replace(chr(34) + "../../../../src/", chr(34) + str(ROOT) + "/src/")
    text = text.replace(chr(34) + "vendor/", chr(34) + str(HERE) + "/harness/vendor/")
    text = text.replace("[profile.release.package.wake_elapsed]\ncodegen-units = 256\n", "")
    manifest.write_text(text, encoding="utf-8")
    rebuild.HERE = out
    image = rebuild.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    found = rebuild.search(image, rebuild.build(out / "target", False), set())
    print("cgu16 equal targets", len(found), "of", len(rebuild.EXPECT))


if __name__ == "__main__":
    main()
