"""Replay the committed retain bodies against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-retain-predicates"


class RetainPredicates(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("bridge_retain_verify", PACKET / "verify.py")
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
        self.assertEqual(len(rows), 31)
        for row in rows:
            active = listed[row["id"]]
            if row["start"] == 0x57F1080:
                # The statistics twins now resolve the remaining retain_mut operands.
                packet = PACKET.parent / "RE-010-node115-i3917-step2-a"
                candidates = json.loads((packet / "candidates.json").read_text())["windows"]
                placed, = (w for w in candidates if w["id"] == row["id"])
                self.assertEqual(active, dict(placed, prior_candidate=row))
                for key in ("component", "target", "start", "end", "target_body_sha256"):
                    self.assertEqual(active[key], row[key])
                self.assertIsNone(active["relocations"])
                source = active["source"]
                self.assertEqual(source["path"], (packet / "placed.bin").relative_to(ROOT).as_posix())
                self.assertEqual(source["length"], row["end"] - row["start"])
                start = source["offset"]
                body = (packet / "placed.bin").read_bytes()[start:start + source["length"]]
                self.assertEqual(module.digest(body), source["body_sha256"])
                self.assertEqual(source["body_sha256"], row["target_body_sha256"])
            else:
                orig = active
                while isinstance(orig, dict) and orig != row and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual((active["start"], active["end"], active["target_body_sha256"]),
                                 (row["start"], row["end"], row["target_body_sha256"]))
                self.assertEqual(orig, row)


if __name__ == "__main__":
    unittest.main()
