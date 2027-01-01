import ast, io, tarfile, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-const-hex-reference-fixes/verify.py'

def make_tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf

class TarfileExtractallFilterDataTest(unittest.TestCase):
    def test_every_extractall_uses_data_filter(self):
        calls = [n for n in ast.walk(ast.parse(TARGET.read_text(encoding="utf-8")))
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "extractall"]
        self.assertTrue(calls)
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            self.assertIn("filter", kw)
            self.assertEqual(kw["filter"].value, "data")

    def test_traversal_member_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "dest"; dest.mkdir()
            with tarfile.open(fileobj=make_tar([("../evil.txt", b"x")])) as tf:
                with self.assertRaises(tarfile.FilterError):
                    tf.extractall(dest, filter="data")
            self.assertFalse((Path(td) / "evil.txt").exists())

    def test_canonical_members_extract_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "dest"; dest.mkdir()
            with tarfile.open(fileobj=make_tar([("a.txt", b"alpha"), ("sub/b.txt", b"beta")])) as tf:
                tf.extractall(dest, filter="data")
            self.assertEqual((dest / "a.txt").read_bytes(), b"alpha")
            self.assertEqual((dest / "sub" / "b.txt").read_bytes(), b"beta")

if __name__ == "__main__":
    unittest.main()
