"""Control: the same harness and flags with -C codegen-units=16 instead of 2. Prints each de::drop_evm body the build
produces and whether it is equal to node 115 0x29f0bd0 outside relocations. Static; runs no node code."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Node, Object, compare  # noqa: E402
from verify import BIN, SPEC  # noqa: E402

with tempfile.TemporaryDirectory(prefix="evm-drop-control-") as tmp:
    env = dict(os.environ, CARGO_TARGET_DIR=tmp)
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP"):
        env.pop(key, None)
    build = [a if a != "codegen-units=2" else "codegen-units=16" for a in SPEC.build]
    subprocess.run(build, cwd=HERE / "harness", env=env, check=True)
    node = Node()
    target = node.read(0x29F0BD0, 0x29F0CD4 - 0x29F0BD0)
    found = 0
    for path in sorted((Path(tmp) / "release/deps").glob(BIN + "-*.o")):
        for name, code, relocations in Object(path.read_bytes()).functions():
            if "2de8drop_evm" in name:
                found += 1
                same = len(code) == len(target) and compare(code, target, relocations)["relocation_qualified"]
                print("%d B, relocation-qualified %s: %s" % (len(code), same, name[:120]))
    print("control: %d drop_evm bodies at codegen-units=16" % found)
