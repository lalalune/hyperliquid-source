"""Control: the same harness without harness/sg.sh (no -Zshare-generics). Prints each Host::sstore_skip_cold_load
body that the build produces and whether it is equal to node 115 0x2977910 outside relocations. Static."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Node, Object, compare  # noqa: E402
from verify import BIN, HOST, SPEC  # noqa: E402

with tempfile.TemporaryDirectory(prefix="host-sstore-control-") as tmp:
    env = dict(os.environ, CARGO_TARGET_DIR=tmp)
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP"):
        env.pop(key, None)
    subprocess.run(SPEC.build, cwd=HERE / "harness", env=env, check=True)
    node = Node()
    target = node.read(0x2977910, 0x2977CC4 - 0x2977910)
    found = 0
    for path in sorted((Path(tmp) / "release/deps").glob(BIN + "-*.o")):
        for name, code, relocations in Object(path.read_bytes()).functions():
            if re.search(HOST, name) or "21sstore_skip_cold_load" in name:
                found += 1
                same = len(code) == len(target) and compare(code, target, relocations)["relocation_qualified"]
                print("%d B, relocation-qualified %s: %s" % (len(code), same, name[:120]))
    print("control: %d sstore_skip_cold_load bodies without share-generics" % found)
