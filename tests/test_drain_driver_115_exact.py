"""Refresh store-ordering guards for the drain-driver model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import drain_driver_115 as subject


def outer():
    return {"inner": {"refcount": 1, "list": []},
            "flag": 0, "agg": 7, "nonempty": 0}


class RefreshOrderingTests(unittest.TestCase):
    def test_malformed_reload_refused_before_agg_store(self):
        state = outer()

        def aggregate(inner):
            state["inner"] = {"refcount": 1, "list": "items"}
            return 99

        with self.assertRaisesRegex(ValueError, "exact list"):
            subject.refresh(state, aggregate)
        self.assertEqual(state["agg"], 7)
        self.assertEqual(state["nonempty"], 0)

    def test_valid_reload_still_stores_both(self):
        state = outer()

        def aggregate(inner):
            state["inner"] = {"refcount": 1, "list": [1]}
            return 99

        subject.refresh(state, aggregate)
        self.assertEqual(state["agg"], 99)
        self.assertEqual(state["nonempty"], 1)


if __name__ == "__main__":
    unittest.main()
