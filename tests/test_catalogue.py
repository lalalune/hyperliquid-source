"""Tests for tools/catalogue.py progress validation."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from catalogue import validate_progress


def chain(count):
    components = []
    progress = {"gates": {"mapped": False, "built": False,
                          "behavior": False, "identity": False},
                "components": {}}
    for index in range(count):
        cid = "c%d" % index
        components.append({
            "id": cid, "name": cid, "scope": "scope",
            "artifact": "artifact", "first_task": "task",
            "depends_on": ["c%d" % (index + 1)] if index + 1 < count else [],
        })
        progress["components"][cid] = {
            "gates": dict(progress["gates"]),
            "raw_equal_bodies": 0, "normalized_only_bodies": 0,
            "total_function_windows": 0, "evidence": [],
        }
    return components, progress


class ValidateProgressTests(unittest.TestCase):
    def test_deep_dependency_chain_validates(self):
        # A chain far past the recursion limit passes instead of
        # raising RecursionError from the cycle walk.
        components, progress = chain(5000)
        with tempfile.TemporaryDirectory() as root:
            validate_progress(components, progress, Path(root))

    def test_deep_dependency_cycle_refused(self):
        components, progress = chain(5000)
        components[-1]["depends_on"] = ["c0"]
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError, "Dependency cycle"):
                validate_progress(components, progress, Path(root))


if __name__ == "__main__":
    unittest.main()
