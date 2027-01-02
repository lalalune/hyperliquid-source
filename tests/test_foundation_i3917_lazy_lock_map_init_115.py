"""Replay the committed LazyLock initialiser body against #115 and compare the registry row with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-foundation-lazy-lock-map-init"


class LazyLockMapInit(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("foundation_lazy_lock_map_init_verify", PACKET / "verify.py")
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
        self.assertEqual(rows[0]["start"], 0x154D2A0)
        self.assertEqual(packet_rows(ROOT, [listed[rows[0]["id"]]], PACKET.name), rows)


if __name__ == "__main__":
    unittest.main()
