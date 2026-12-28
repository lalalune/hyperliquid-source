import ast
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-reader-fields-115"
for _name in ['verify.py', 'edges.py', 'position.py', 'position_build.py']:
    _src = (PACKET / _name).read_text(encoding="utf-8")
    assert "def manifest_entries" in _src, f"{_name}: manifest_entries helper is missing"
    assert "check_manifest()" in _src, f"{_name} never verifies MANIFEST.sha256"
src = (PACKET / 'verify.py').read_text(encoding="utf-8")
tree = ast.parse(src)
node = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "manifest_entries"), None)
assert node is not None, "manifest_entries helper is missing"
ns = {}
exec(compile(ast.Module(body=[node], type_ignores=[]), 'verify.py', "exec"), ns)
manifest_entries = ns["manifest_entries"]

D = "a" * 64


class ManifestEntries(unittest.TestCase):
    def test_duplicate_name_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            manifest_entries(f"{D}  a.py\n{D}  a.py\n")

    def test_escaping_and_malformed_refused(self):
        with self.assertRaisesRegex(ValueError, "escapes"):
            manifest_entries(f"{D}  ../outside.py\n")
        with self.assertRaisesRegex(ValueError, "malformed"):
            manifest_entries("not-a-manifest-line\n")

    def test_pinned_external_allowed_others_refused(self):
        ext = {"../pinned/check.py"}
        self.assertEqual(manifest_entries(f"{D}  ../pinned/check.py\n", ext),
                         {"../pinned/check.py": D})
        with self.assertRaisesRegex(ValueError, "escapes"):
            manifest_entries(f"{D}  ../pinned/other.py\n", ext)

    def test_well_formed_entries(self):
        self.assertEqual(manifest_entries(f"{D}  a.py\n{D}  sub/b.py\n"),
                         {"a.py": D, "sub/b.py": D})


if __name__ == "__main__":
    unittest.main()
