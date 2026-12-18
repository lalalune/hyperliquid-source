"""Use the existing MIT TC map model and substitute the summary fragment."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
tc = here.parent / "RE-008-node115-tc-projection"
subprocess.run([sys.executable, "-B", tc / "model.py", "first"], check=True)
node = Path("node.rs")
src = node.read_text()
view = (here / "block.rs").read_text()
if sys.argv[1] == "parent":
    view = view.replace("committed: self.committed", "committed: self.parent")
if sys.argv[1] == "wrap":
    view = view.replace("saturating_add", "wrapping_add")
src = src[:src.index("// MIT. Partial")] + view + src[src.index("    /// The exported entry"):]
node.write_text(src.replace("map::project", "map::concise"))

# Restore the out-of-line BTree step from the MIT batch 14 iterator.
original = (here.parent / "RE-008-node115-consensus-identity-batch-14/source/consensus_types.rs").read_text()
iterator = original[original.index("pub struct Iter"):original.index("impl<K: Clone")]
rules = Path("rules.rs")
rules.write_text(rules.read_text().split("pub struct Iter")[0] + iterator)
