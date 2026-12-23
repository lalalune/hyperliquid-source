"""Negative controls for the clone_subtree census: rebuild a changed copy of the packet at 4 codegen units and print the
clone_subtree size and whether the body equals one in bodies.bin.

python3 control.py OUT
"""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VARIANTS = {
    "v_copy": ("derive(Clone)]\npub struct V", "derive(Clone, Copy)]\npub struct V"),
    "k_tuple": ("pub struct K(pub [u64; 2]);", "pub struct K(pub u64, pub u64);"),
    "f_last": ("    pub f: bool,\n    pub a: Option<u64>,", "    pub a: Option<u64>,"),
}


def main(out):
    spec = importlib.util.spec_from_file_location("census", HERE / "census.py")
    c = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c)
    blob = (HERE / "bodies.bin").read_bytes()
    known = set(blob[i:i + 1175] for i in range(0, len(blob), 1175))
    for name, (old, new) in VARIANTS.items():
        work = Path(out).resolve() / name
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        for item in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(HERE / item, work / item)
        shutil.copytree(HERE / "app", work / "app")
        main_rs = work / "app/src/main.rs"
        text = main_rs.read_text()
        c.require(text.count(old) == 1, "variant anchor " + name)
        text = text.replace(old, new)
        if name == "f_last":
            text = text.replace("    pub g: Option<u8>,\n", "    pub g: Option<u8>,\n    pub f: bool,\n")
        main_rs.write_text(text)
        env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="4", CARGO_TARGET_DIR=str(work / "t"))
        subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "app", "--release", "--locked", "--", "-C", "save-temps"],
                       cwd=work, env=env, check=True, capture_output=True)
        sizes, same = [], 0
        for o in sorted((work / "t").glob(c.GROUP)):
            for names, body, rels in c.join.helper["object_functions_xindex"](o.read_bytes()):
                if min(names).startswith(c.PREFIX):
                    sizes.append(len(body))
                    same += bytes(body) in known
        print("control", name, "clone_subtree sizes", sorted(sizes), "bodies equal to bodies.bin:", same)


if __name__ == "__main__":
    main(sys.argv[1])
