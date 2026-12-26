import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from rea import _nvm_node_candidates


class NvmNodeOrderTests(unittest.TestCase):
    def test_candidates_are_newest_version_first_not_lexicographic(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            for name in ("v22.23.9", "v24.22.9", "v22.23.10", "v24.22.10",
                         "v26.12.1", "latest"):
                node = home / ".nvm/versions/node" / name / "bin/node"
                node.parent.mkdir(parents=True)
                node.touch()
            ordered = [Path(p).parent.parent.name
                       for p in _nvm_node_candidates(home)]
            self.assertEqual(
                ordered,
                ["v26.12.1", "v24.22.10", "v24.22.9",
                 "v22.23.10", "v22.23.9", "latest"])


if __name__ == "__main__":
    unittest.main()
