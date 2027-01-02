"""sleep_retry with an Ipv4Addr attempt (RE-001-node115-foundation-sleep-retry-ipv4)."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_abci_config_readers_115 as base

NAME = "RE-001-node115-foundation-sleep-retry-ipv4"


class FoundationSleepRetryIpv4115(base.AbciObjectPackets115):
    def test_packets(self):
        self.check(NAME, 1, 568)

    def test_literal_end(self):
        doc = json.loads((base.ITEMS / NAME / "records.json").read_text(encoding='utf-8'))
        ends = [b for r in doc["records"] for b in r["bindings"] if "literal_end" in b]
        self.assertEqual(len(ends), 1)
        for b in ends:
            whole = bytes.fromhex(b["literal_end"])
            self.assertEqual(self.node.read(int(b["node"], 16) - len(whole), len(whole)), whole)

    def test_registered(self):
        w = self.windows[0x26A1F70]
        self.assertEqual((w.get("prior_candidate") or w)["evidence"], "research/work-items/" + NAME + "/records.json")
        self.assertEqual(w["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
