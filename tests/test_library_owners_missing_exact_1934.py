"""Regression: missing/duplicated corrected windows must be refused."""
import importlib.util
from pathlib import Path
import types
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-library-owner-corrections"
# Load without running the CLI dispatch (present unguarded on old main).
source = (PACKET / "owners.py").read_text()
dispatch = 'dict(derive=derive, apply=apply, check=check)[sys.argv[1].lstrip("-")]()'
v = types.ModuleType("library_owners")
v.__file__ = str(PACKET / "owners.py")
exec(compile(source.replace(dispatch, "pass"), v.__file__, "exec"), v.__dict__)
import json
import tempfile
import unittest
from unittest.mock import patch


class OwnersExact(unittest.TestCase):
    def test_cli_dispatch_guarded(self):
        self.assertIn('if __name__ == "__main__":', source)

    def test_missing_corrected_window_refused(self):
        rows = [{"id": "gone", "dependency": None}]
        with patch.object(v, "rows", rows), \
                patch.object(v, "registered", lambda: {}), \
                patch.object(v, "vaults_before", lambda rs: rs):
            with self.assertRaisesRegex(SystemExit, "old owner"):
                v.check()

    def test_duplicate_registered_window_refused(self):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i in range(2):
                f = Path(d) / f"shard{i}.json"
                f.write_text(json.dumps({"windows": [{"id": "w"}]}))
                paths.append(f)
            with patch.object(v, "files", lambda: paths):
                with self.assertRaisesRegex(SystemExit, "duplicate registered"):
                    v.registered()


if __name__ == "__main__":
    unittest.main()
