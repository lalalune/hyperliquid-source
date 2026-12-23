"""Controls for node #115 revm-context-interface JournalEntry::revert 0x5be3400 (RE-002-node115-revm-journal-entry-revert)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-revm-journal-entry-revert"
spec = importlib.util.spec_from_file_location("revm_journal_entry_revert", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class RevmJournalEntryRevertTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = json.loads((PACKET / "records.json").read_text())
        cls.compiled = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.compiled), self.recorded)
        r = self.recorded["records"][0]
        self.assertEqual((r["comparison"]["bytes"], r["comparison"]["raw_equal_bytes"], r["relaxed_tls_sequences"]),
                         (1865, 1665, 1))

    def test_body_is_relaxed_compiled_body(self):
        relaxed = b"".join(packet.relax(b, rels)[0] for b, rels in self.compiled)
        self.assertEqual((PACKET / "body.bin").read_bytes(), relaxed)
        self.assertNotEqual(relaxed, (PACKET / "compiled.bin").read_bytes())

    def test_controls(self):
        packet.controls(self.image, self.compiled)

    def test_registry_rows(self):
        shard = json.loads(packet.SHARD.read_text())
        self.assertEqual(shard["windows"], packet.windows(self.recorded))
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(packet.SHARD.relative_to(ROOT).as_posix(), index["shards"])
        self.assertEqual([w["start"] for w in shard["windows"]], [0x5BE3400, 0x5BE3340])

    def test_replaced_window_is_gone_and_not_registered_twice(self):
        starts = [r["start"] for r in self.recorded["records"]]
        self.assertEqual(starts, [0x5BE3400, 0x5BE3340])
        self.assertEqual(self.recorded["records"][1]["comparison"]["raw_equal_bytes"], 174)
        self.assertEqual(packet.SAME_EXTENT_REGISTERED, {})
        self.assertEqual(set(packet.REPLACES), {0x5BE3340})
        hits = []
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(path.read_text())["windows"]:
                if w["start"] < 0x5BE33FD and 0x5BE3340 < w["end"]:
                    hits.append(w["id"])
        self.assertEqual(hits, ["node115-revm-transient-remove-value-5be3340"])


if __name__ == "__main__":
    unittest.main()
