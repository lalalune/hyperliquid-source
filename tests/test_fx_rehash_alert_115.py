"""Replay the committed std HashMap reserve_rehash body 0x1556cb0 against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-fx-rehash-alert"


class FxRehashAlert(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("fx_rehash_alert_verify", PACKET / "verify.py")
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
        listed = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in json.loads((ROOT / "research/byte-windows/foundation-fx-rehash-alert.json").read_text())["windows"]}
        self.assertEqual(len(rows), 1)
        for row in rows:
            self.assertEqual(listed[row["id"]], row)


if __name__ == "__main__":
    unittest.main()
