"""exact-copy search.py own_ids cache must notice a shard rewritten with mtime restored."""
import ast
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-001-node115-exact-copy-registration/search.py"


def load_own_ids(root):
    tree = ast.parse((ROOT / REL).read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "own_ids")
    ns = {"ROOT": root, "SHARDS": {"strict": "a.json", "differing": "b.json"}, "json": json}
    exec(compile(ast.Module([fn], []), REL, "exec"), ns)
    ns["own_ids"].cache = None, set()
    return ns["own_ids"]


class OwnIdsCacheTests(unittest.TestCase):
    def test_mtime_restored_rewrite_not_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard = root / "a.json"
            shard.write_text(json.dumps({"windows": [{"id": "old-id"}]}))
            (root / "b.json").write_text(json.dumps({"windows": []}))
            own_ids = load_own_ids(root)
            self.assertEqual(own_ids(), {"old-id"})
            before = shard.stat()
            # Same-size rewrite with the original mtime restored.
            shard.write_text(json.dumps({"windows": [{"id": "new-id"}]}))
            os.utime(shard, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(own_ids(), {"new-id"})


if __name__ == "__main__":
    unittest.main()
