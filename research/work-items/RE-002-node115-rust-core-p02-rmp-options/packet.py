"""RE-002 node 115: Option<StarRestriction> MessagePack readers, rebuilt from source with rmp-serde 1.3.0.

Runs the packet tool of RE-002-node115-rust-core-p02-state-drops (same options: --build --match --trim --register --verify --list)
on this directory: its harness/, windows.json, bodies.bin, registry shard and record prefix. Only serde_core and rmp-serde
generic instances are candidates here. The captured binary is read, never executed. Run from the repository root.
"""
import importlib.util, os, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("p02_packet", HERE.parent / "RE-002-node115-rust-core-p02-state-drops/packet.py")
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
B.HERE, B.REL = HERE, str(HERE.relative_to(B.ROOT))
B.SHARD = "research/byte-windows/rust-core-p02-rmp-options.json"
B.PREFIX = "node115-p02-rmp-option-"
B.BINS = sorted(p.stem for p in sorted((HERE / "harness/src/bin").glob("*.rs")))
B.PART = {int(x, 16) for x in (HERE / "allocation.txt").read_text().split()}


def owner(d):
    if d.startswith(("serde_core::de::impls::", "<&mut rmp_serde::")): return "vendored-crates"


B.owner = owner

if __name__ == "__main__":
    a = sys.argv
    paths = B.build() if "--build" in a else sorted(Path(os.environ["P02_OBJECTS"]).glob("*.o")) if "P02_OBJECTS" in os.environ else None
    if "--match" in a: B.match(paths)
    if "--trim" in a: B.trim()
    if "--list" in a: B.listing()
    if "--register" in a: B.register()
    if "--verify" in a: print("windows %d bytes %d raw-equal %d corrupted copies rejected %d" % B.verify())
