"""Replay the committed ValidatorConfig sequence visitor body against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-validator-config-seq"


class ValidatorConfigSeq(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("consensus_validator_config_seq_verify", PACKET / "verify.py")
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
        listed = {w["id"]: w for w in json.loads((ROOT / "research/byte-windows/consensus-validator-config-seq.json").read_text())["windows"]}
        self.assertEqual(len(rows), 1)
        for row in rows:
            orig = listed[row["id"]]
            while "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig, row)


if __name__ == "__main__":
    unittest.main()
