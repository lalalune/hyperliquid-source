import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vaults_registry_i3925 as vreg  # noqa: E402

SHARD = "research/byte-windows/fp-vaults.json"


class IndexAliasShardTest(unittest.TestCase):
    def _registry(self, root, alias):
        (root / "research" / "byte-windows").mkdir(parents=True)
        index = root / "research" / "byte-windows.json"
        index.write_text(json.dumps(
            {"schema_version": 1, "shards": [SHARD],
             "windows": [{"id": "a", "v": 1}]}))
        if alias == "hardlink":
            os.link(index, root / SHARD)
        else:
            os.symlink(index, root / SHARD)
        return index

    def test_shard_aliasing_the_index_is_refused_before_any_write(self):
        for alias in ("hardlink", "symlink"):
            with self.subTest(alias=alias), \
                    tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td).resolve()
                index = self._registry(root, alias)
                before = index.read_bytes()
                old_root = vreg.ROOT
                vreg.ROOT = root
                try:
                    # The read path refuses this registry outright:
                    # load_registry seeds its seen-file set with the
                    # index inode, so a shard naming the index again
                    # is a duplicate shard file.
                    with self.assertRaises(ValueError):
                        vreg.load()
                    # The write path must fail closed the same way,
                    # not rewrite the one file as both shard and
                    # index and report success on a registry load()
                    # still refuses.
                    with self.assertRaises(ValueError):
                        vreg.replace_windows([{"id": "a", "v": 2}])
                finally:
                    vreg.ROOT = old_root
                self.assertEqual(index.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
