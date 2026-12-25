"""Replay the committed EthEventId visitor body against #115 and compare the registry rows with the report."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-eth-event-id-visitor"
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class EthEventIdVisitor(unittest.TestCase):
    def test_packet_and_registry(self):
        spec = importlib.util.spec_from_file_location("bridge_eth_event_id_verify", PACKET / "verify.py")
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
        # A later packet may have filled the fields; the row it replaced must be the one of this packet.
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text()))
        for row in rows:
            held = chain.pinned(listed[row["id"]], lambda w: w["source"]["path"] == row["source"]["path"])
            self.assertEqual({key: held.get(key) for key in row}, row)


if __name__ == "__main__":
    unittest.main()
