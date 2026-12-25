"""Rebuild the node 115 open vote counter 0x4351a50 and compare it with every field checked.

The builds, the comparison and the rejected changes are those of RE-011-i3917-bridge-open-vote-counts/verify.py, run on
the probe of this packet with one counter.

  verify.py            two clean builds; fail on any drift from bodies.bin and records.json
  verify.py --write    write those two files
  verify.py --before   as above, and require that no registered window touches the function
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("open_vote_counts", HERE.parent / "RE-011-i3917-bridge-open-vote-counts/verify.py")
counts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(counts)
counts.HERE = HERE
# Counter, component, caller and call site in the target, outer tree step, ring search and tree search.
counts.COUNTERS = {"count_pair_votes": (0x4351A50, "l1-shared", 0x368EEB0, 0x368F4A5, 0x37CC960, 0x4555910, 0x35BE600)}
counts.CALLEES = [0x368EEB0, 0x37CC960, 0x4555910, 0x35BE600, counts.TREE_NEXT, *counts.SLOTS.values()]

if __name__ == "__main__":
    counts.main()
