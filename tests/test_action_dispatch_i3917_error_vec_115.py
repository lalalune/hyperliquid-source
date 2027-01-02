"""Replay the committed one-element Vec<Error> helper body against #115 and compare the registry row with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-action-dispatch-error-vec"


class ErrorVec(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("action_dispatch_error_vec_verify", PACKET / "verify.py")
        module = importlib.util.module_from_spec(spec)
        saved, others = list(sys.path), {n: sys.modules.pop(n, None) for n in ("functions", "objects")}
        try:
            spec.loader.exec_module(module)
            if (ROOT / "artifacts/node/115/hl-node").exists():
                module.main([])
            rows = module.rows_for_registry(json.loads((PACKET / "records.json").read_text(encoding='utf-8')))
        finally:
            sys.path[:] = saved
            for name, old in others.items():
                sys.modules.pop(name, None)
                if old is not None:
                    sys.modules[name] = old
        listed = {w["id"]: w for w in json.loads((ROOT / "research/byte-windows/bridge-p01.json").read_text(encoding='utf-8'))["windows"]}
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["start"], 0x420CBA0)
        live = listed[rows[0]["id"]]
        orig = live
        while orig != rows[0] and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig, rows[0])
        self.assertEqual((live["start"], live["end"], live["target_body_sha256"]),
                         (rows[0]["start"], rows[0]["end"], rows[0]["target_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
