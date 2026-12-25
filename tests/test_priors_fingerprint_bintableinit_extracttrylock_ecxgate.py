import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_1walk_extract_trylock_1site  # noqa: E402
import node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site  # noqa: E402

MODULES = (node115_lu_bintableinit_caller_1walk_extract_trylock_1site, node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site)


class PriorsFingerprintTests(unittest.TestCase):
    def test_same_size_mtime_preserved_edit_invalidates(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__), tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td) / "repo"
                peer = root / "research" / "adjacent"
                peer.mkdir(parents=True)
                rec = peer / "records.json"
                rec.write_bytes(b'{"windows":["0x1000..0x1010"]}')
                st = rec.stat()
                before = mod._priors_fingerprint(str(root), [str(rec)])
                rec.write_bytes(b'{"windows":["0x1000..0x1011"]}')  # same size
                os.utime(rec, ns=(st.st_atime_ns, st.st_mtime_ns))
                after = mod._priors_fingerprint(str(root), [str(rec)])
                self.assertNotEqual(before, after)

    def test_unchanged_is_stable(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__), tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td) / "repo"
                root.mkdir()
                rec = root / "records.json"
                rec.write_bytes(b'{"windows":[]}')
                self.assertEqual(mod._priors_fingerprint(str(root), [str(rec)]),
                                 mod._priors_fingerprint(str(root), [str(rec)]))


if __name__ == "__main__":
    unittest.main()
