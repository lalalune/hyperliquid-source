"""Replay the committed Error::Bytes(to_vec) helper body against #115 and compare the registry row with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-action-wire-bytes-error"


class BytesError(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("action_wire_bytes_error_verify", PACKET / "verify.py")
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
        self.assertEqual(len(rows), 2)
        self.assertEqual([r["start"] for r in rows], [0x3BE5730, 0x3CED3B0])
        for row in rows:
            w = listed[row["id"]]
            orig = w
            while isinstance(orig, dict) and orig != row and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))
            self.assertEqual(orig, row)


if __name__ == "__main__":
    unittest.main()
