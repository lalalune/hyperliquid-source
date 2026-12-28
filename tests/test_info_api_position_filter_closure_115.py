"""Checks for the partial filtered position-row closure packet (0x2c7fd80, node 115). No build, no node execution."""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-015-node115-info-api-position-filter-closure"
NODE = ROOT / "artifacts/node/115/hl-node"


class PositionFilterClosurePacket(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-position-filter-closure/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callers.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/myerr/Cargo.toml', 'harness/myerr/src/lib.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'offline.log', 'reproduce.py'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_logged_counts_match_readme(self):
        log = (HERE / "offline.log").read_text()
        self.assertIn("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", log)
        full = log.split("reproduce.py\n", 1)[1]
        got = {m.group(1): (int(m.group(2)), int(m.group(3)))
               for m in re.finditer(r"^(\w+)\s+twin_0x2c7fd80_diff_lines=(\d+) .* standalone_0x514d080_diff_lines=(\d+)", full, re.M)}
        expected = {"base": (193, 0), "ref_key": (195, 0), "if_else": (193, 0), "bool_then": (188, 0),
                    "source_first": (209, 0), "user_copy_first": (235, 0), "user_by_ref": (183, 175)}
        self.assertEqual(got, expected)
        readme = (HERE / "README.md").read_text()
        for name, (twin, row) in expected.items():
            self.assertRegex(readme, r"\| %s[^|]*\| %d \| %d" % (name, twin, row))

    def test_variants_known(self):
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(HERE))
        try:
            import reproduce
        finally:
            sys.path.pop(0)
        self.assertEqual(sorted(reproduce.VARIANTS), sorted(["base", "ref_key", "if_else", "bool_then",
                                                             "source_first", "user_copy_first", "user_by_ref"]))
        lib = (HERE / "harness/mylib/src/lib.rs").read_text()
        for name, edits in reproduce.VARIANTS.items():
            for old, _ in edits:
                if not old.startswith("MAIN"):
                    self.assertEqual(lib.count(old), 1, name)

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_callers(self):
        out = subprocess.run([sys.executable, str(HERE / "callers.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn("['0x2371089', '0x23712df']", out)


if __name__ == "__main__":
    unittest.main()
