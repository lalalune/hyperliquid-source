"""Combine the MIT batch 25 builder and batch 14 iterator with the TC projection."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
source = here.parent/"RE-008-node115-consensus-identity-batch-25/source"
a = (here.parent/"RE-008-node115-consensus-identity-batch-14/source/consensus_types.rs").read_text(encoding="utf-8")
it = a[a.index("pub struct Iter"):a.index("/// The node keeps")]
it += a[a.index("impl<'a, K, V> Iterator"):a.index("impl<K: Clone")].replace(
    "next_large(entries)", "entries.next()")
Path("rules.rs").write_text((source/"rules.rs").read_text(encoding="utf-8") +
                            "\nuse std::collections::{btree_map,vec_deque};\n" + it, encoding="utf-8")

probe = (here/"project.rs").read_text(encoding="utf-8")
if sys.argv[1] == "swapped":
    probe = probe.replace("round: c.round,", "round: c.high_qc_round,").replace(
        "high_qc_round: c.high_qc_round,", "high_qc_round: c.round,")
if sys.argv[1] == "stride":
    probe = probe.replace("[u64; 9]", "[u64; 8]").replace(">() == 104", ">() == 96")
node = (source/"node.rs").read_text(encoding="utf-8")
node = node.replace("    /// The exported entry", probe + "\n    /// The exported entry")
node = node.replace("    keep::<Address, Word>();",
                    "    black_box(map::project as *const ());\n    keep::<Address, Word>();")
Path("node.rs").write_text(node, encoding="utf-8")
