"""Report the Rust roots, in-tree files and explicit externs used by rebuild.sh."""
from hashlib import sha256
from pathlib import Path
import sys


def pins(group, root, sources, crates):
    paths = set(sources)
    for sub, names in crates:
        for name in names.split():
            found, = sorted((root/sub).glob(f"lib{name}-*.rlib"))
            paths.add(found)
    for p in sorted(paths):
        print(f"{sha256(p.read_bytes()).hexdigest()}  {group}/{p.relative_to(root)}")


if __name__ == "__main__":
    j, a = (Path(p).resolve() for p in sys.argv[1:])
    pins("journal", j, [*sorted((j/"account").glob("*.rs")), j/"liblf.rlib", j/"probe/Cargo.lock",
                         j/"json/Cargo.lock", Path((j/"serde").read_text().strip())],
         [("target/release/deps", "alloy_primitives serde_json"),
          ("base/release/deps", "chrono anyhow node115_base")])
    pins("archive", a, [*sorted((a/"linked/src").rglob("*.rs")), *sorted((a/"linked").glob("*.rs")),
                        *sorted((a/"linked").glob("*.rlib"))],
         [("deps/release/deps", "rocksdb tikv_jemallocator chrono"),
          ("evm/release/deps", "rmp_serde rmp serde serde_json alloy_primitives evm_ser_wire const_hex itoa")])
