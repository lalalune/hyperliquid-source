"""Missing documented fields for tools/threshold_store_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "threshold_store_115", ROOT / "tools" / "threshold_store_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MissingFieldsTests(unittest.TestCase):
    def test_dropped_field_refuses_cleanly_everywhere(self):
        m = load()
        for field in ("f28", "f30", "coll_size", "coll_inline",
                      "coll_heap", "coll_heap_capacity",
                      "scan_inline", "scan_heap", "scan_extra"):
            for call in (m.collection, m.recompute,
                         lambda o: m.set_threshold(o, 5)):
                obj = m.make_obj(f28=100, f30=90)
                del obj[field]
                with self.subTest(field=field, call=call):
                    with self.assertRaises(m.ThresholdStoreError):
                        call(obj)
        # Exact documented shape still works end to end.
        obj = m.make_obj(f28=10, f30=100,
                         scan_inline=[(0, m.make_element(0, 5))],
                         scan_extra=1)
        m.set_threshold(obj, 20)
        self.assertEqual(len(m.collection(obj)), 1)
        self.assertEqual(obj["f28"], m.SENTINEL)


if __name__ == "__main__":
    unittest.main()
