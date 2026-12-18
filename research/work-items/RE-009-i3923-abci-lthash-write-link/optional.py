"""Re-link each clean dependency build with a Result to Option conversion."""
import json
from pathlib import Path
import subprocess
import sys

from build import HERE, sha, require


def source():
    s = (HERE/"linked.rs").read_text()
    require(s.count(".unwrap_or_default()") == 1, "serializer fallback")
    return s.replace(".unwrap_or_default()", ".ok().unwrap_or_default()")


def variant(p):
    out = p/"optional"
    out.mkdir()
    config = json.loads((p/"build.json").read_bytes())
    for name in ["w2", "target", "db-target", "allocator.rs", "libbitvec.rlib", "librevm_primitives.rlib",
                 "librevm_bytecode.rlib", "librows18.rlib"]:
        (out/name).symlink_to((p/name).resolve())
    (out/"linked.rs").write_text(source())
    config["inputs"]["linked.rs"] = sha(source().encode())
    config["base_link"] = sha((p/"linked").read_bytes())
    subprocess.run(config["commands"][-1], cwd=out, check=True)
    (out/"build.json").write_text(json.dumps(config, indent=2)+"\n")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        variant(Path(arg))
