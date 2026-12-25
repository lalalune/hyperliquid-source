"""Control: the same harness with -Zshare-generics=yes for every compiled crate (RUSTFLAGS, RUSTC_BOOTSTRAP=1).
Prints each JournalInner::load_account_optional body and whether it is equal to node 115 0x5463860 or 0x2971760
outside relocations. Static; runs no node code."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Node, Object, compare  # noqa: E402
from verify import BIN, LOAD, SPEC  # noqa: E402

with tempfile.TemporaryDirectory(prefix="load-account-control-") as tmp:
    env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0", RUSTC_BOOTSTRAP="1",
               RUSTFLAGS="-Zshare-generics=yes")
    env.pop("RUSTC_WRAPPER", None)
    subprocess.run(SPEC.build, cwd=HERE / "harness", env=env, check=True)
    node = Node()
    targets = {start: node.read(start, node.fdes[start] - start) for start, _ in SPEC.targets}
    found = 0
    for path in sorted((Path(tmp) / "release/deps").glob(BIN + "-*.o")):
        for name, code, relocations in Object(path.read_bytes()).functions():
            if re.search(LOAD, name):
                found += 1
                fits = ["%#x" % s for s, t in targets.items()
                        if len(code) == len(t) and compare(code, t, relocations)["relocation_qualified"]]
                calls = sorted(set(r["symbol"] for r in relocations if "initialize" in r["symbol"]))
                print("%d B, fits %s, initialize relocations %s: %s" % (len(code), fits or "none", calls, name[:100]))
    print("control: %d load_account_optional bodies with share-generics" % found)
