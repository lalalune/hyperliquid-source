import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ITEMS = REPO / "research/work-items"
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(ITEMS / "RE-009-node115-abci-config-readers"))
import byte_progress
import harness

PACKETS = {"RE-009-node115-abci-config-readers": (10, 5968),
           "RE-009-node115-abci-collection-state-writers": (14, 12446),
           "RE-009-node115-abci-template-instance-clone": (9, 4104),
           "RE-009-node115-abci-user-chain-iterators": (9, 15306),
           "RE-009-node115-abci-quorum-row-seq-element": (4, 5396),
           "RE-009-node115-orderbook-user-order-filter": (8, 5928),
           "RE-009-node115-abci-owned-vec-fields": (12, 1980),
           "RE-009-node115-abci-owned-vec-l1map": (6, 2037),
           "RE-009-node115-abci-frozen-users-field": (3, 957),
           "RE-009-node115-abci-l1map16-field": (6, 1626),
           "RE-009-node115-abci-const-key-l1map-fields": (7, 2432),
           "RE-009-node115-abci-multisig-signers-json": (3, 1554),
           "RE-009-node115-abci-nm-pair-json": (3, 1785),
           "RE-009-node115-abci-delayed-action-json": (3, 2136),
           "RE-009-node115-abci-tail-const-key-fields": (4, 730),
           "RE-009-node115-abci-locus-msc-field": (1, 978),
           "RE-009-node115-l1-create-vault-tuple-writer": (1, 574)}


class AbciObjectPackets115(unittest.TestCase):
    """Committed object-file bodies against the node: bytes, literals, jump tables and registry."""

    @classmethod
    def setUpClass(cls):
        cls.node = harness.Node()
        cls.windows = {w["start"]: w for w in byte_progress.load_registry(REPO)["windows"]
                       if w["target"] == "node115"}

    def check(self, name, count, size):
        packet = ITEMS / name
        doc = json.loads((packet / "records.json").read_text(encoding='utf-8'))
        blob = (packet / "bodies.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], harness.SHA256)
        self.assertEqual(len(doc["records"]), count)
        self.assertEqual(sum(r["end"] - r["start"] for r in doc["records"]), size)
        for r in doc["records"]:
            native = self.node.body(r["start"])
            body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
            self.assertEqual(len(native), r["end"] - r["start"])
            self.assertEqual(hashlib.sha256(native).hexdigest(), r["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), r["source_body_sha256"])
            self.assertTrue(byte_progress.compare(body, native, r["relocations"])["relocation_qualified"])
            bad = bytes([body[0] ^ 1]) + body[1:]
            self.assertFalse(byte_progress.compare(bad, native, r["relocations"])["relocation_qualified"])
            merged = r.get("merged", {})
            self.assertTrue(harness.consistent(r["bindings"], merged))
            if merged:
                self.assertFalse(harness.consistent(r["bindings"]))
            for b in r["bindings"]:
                va = int(b["node"], 16) if b["node"].startswith("0x") else None
                if "literal" in b:
                    want = bytes.fromhex(b["literal"])
                    self.assertEqual(self.node.read(va, len(want)), want)
                if "jump_table" in b:
                    found = [va + int.from_bytes(self.node.read(va + 4 * i, 4), "little", signed=True) - r["start"]
                             for i in range(len(b["jump_table"]))]
                    self.assertEqual(found, b["jump_table"])
            self.assertEqual(self.windows[r["start"]]["end"], r["end"])

    def test_packets(self):
        for name, (count, size) in PACKETS.items():
            with self.subTest(name):
                self.check(name, count, size)


if __name__ == "__main__":
    unittest.main()
