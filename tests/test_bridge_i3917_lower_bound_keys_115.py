"""Replay the committed lower_bound bodies against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-lower-bound-keys"


class LowerBoundKeys(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("bridge_lower_bound_keys_verify", PACKET / "verify.py")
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
        sys.path.insert(0, str(ROOT / "tools"))
        from packet_files import as_registered
        windows = json.loads((ROOT / "research/byte-windows/bridge-p01.json").read_text())["windows"]
        listed = {w["id"]: w for w in as_registered(windows, PACKET.name)}
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertEqual(listed[row["id"]], row)


if __name__ == "__main__":
    unittest.main()
