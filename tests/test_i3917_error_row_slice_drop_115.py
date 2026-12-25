"""Replay the committed error-row slice drop body against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-error-row-slice-drop"


class ErrorRowSliceDrop(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("error_row_slice_drop_verify", PACKET / "verify.py")
        module = importlib.util.module_from_spec(spec)
        saved, others = list(sys.path), {n: sys.modules.pop(n, None) for n in ("functions", "objects")}
        try:
            spec.loader.exec_module(module)
            if (ROOT / "artifacts/node/115/hl-node").exists():
                module.main([])
            rows = module.rows_for_registry(json.loads((PACKET / "records.json").read_text()))
        finally:
            sys.path[:] = saved
            for name, old in others.items():
                sys.modules.pop(name, None)
                if old is not None:
                    sys.modules[name] = old
        listed = {w["id"]: w for w in json.loads((ROOT / "research/byte-windows/bridge-p01.json").read_text())["windows"]}
        self.assertEqual(len(rows), 3)
        for row in rows:
            live = listed[row["id"]]
            orig = live
            while orig != row and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig, row)
            self.assertEqual((live["start"], live["end"], live["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
