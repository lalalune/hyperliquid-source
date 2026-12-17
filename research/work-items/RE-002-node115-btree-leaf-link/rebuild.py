"""Link the independently held-out BTree remove_leaf_kv functions."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    replay = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-bulk-link/rebuild.py"))
    replay["main"](HERE)
