"""Stage only the locked, public Cargo inputs inside worker scratch."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tomllib

source = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
dest = Path(sys.argv[1]) / "registry"
index = "index.crates.io-1949cf8c6b5b557f"


def copy(name):
    path = dest / name
    path.parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(source / name, path)


copy(Path("index", index, "config.json"))
for item in tomllib.loads(Path(sys.argv[2]).read_text())["package"]:
    if "checksum" not in item:
        continue
    name = item["name"]
    crate = Path("cache", index, f"{name}-{item['version']}.crate")
    if len(name) == 3:
        prefix = Path("3", name[0])
    else:
        prefix = Path(name[:2], name[2:4])
    copy(Path("index", index, ".cache", prefix, name))
    if (source / crate).is_file():  # platform-specific archives may be absent
        if hashlib.sha256((source / crate).read_bytes()).hexdigest() != item["checksum"]:
            raise ValueError(f"wrong archive for {name}")
        copy(crate)
