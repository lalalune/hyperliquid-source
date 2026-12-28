"""Build the level projection twice, then change one input at a time. No executables run."""
from pathlib import Path
import shutil
import subprocess
import sys

import verify as v


def build(root, label, text):
    folder = root / label
    folder.mkdir()
    (folder / "main.rs").write_text(text, encoding="utf-8")
    subprocess.run([
        "rustc", "+1.95.0", "--edition", "2024", "-Copt-level=3", "-Coverflow-checks=yes",
        "--target", "x86_64-unknown-linux-gnu", "-Ccodegen-units=5", "-Clto=thin",
        "-Csave-temps", "-Clinker=true", "--crate-name", "holder_clone", "main.rs",
    ], cwd=folder, check=True)
    return folder


def sizes(folder):
    symbols = v.functions(folder)
    root, = [k for k in symbols if "10copy_level17h" in k]
    return [symbols[root][3]] + [symbols[v.child(symbols, root, pos)][3] for pos in (93, 316)]


def main(out):
    out.mkdir(parents=True)
    fixture = out / v.PRIOR.name / "harness"
    fixture.mkdir(parents=True)
    shutil.copyfile(v.PRIOR / "harness/main.rs", fixture / "main.rs")
    text = (v.HERE / "main.rs").read_text(encoding="utf-8")
    for label in ("first", "second"):
        folder = build(out, label, text)
        subprocess.run([sys.executable, "-B", v.HERE / "verify.py", "--objects", folder], check=True)
    reversed_map = text.replace("Map<Key, u64>", "Map<u64, Key>").replace(
        "IntoIter<Key, u64>", "IntoIter<u64, Key>").replace("Option<(Key, u64)>", "Option<(u64, Key)>")
    without = text.replace("    black_box(take_next as *const ());\n", "")
    for label, source, expected in (("reversed", reversed_map, [334, 985, 171]),
                                    ("without", without, [334, 993, 43])):
        found = sizes(build(out, label, source))
        v.require(found == expected, f"{label}: {found}")
        print(label, "clone, subtree, drop:", *found)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
