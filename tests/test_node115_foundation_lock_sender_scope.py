"""Check the lock scope that owns a tokio sender against node #115 0x4f1c5a0 and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-001-node115-foundation-lock-sender-scope"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location("lock_sender_scope", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class LockSenderScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"body.bin").read_bytes()
        cls.target = packet.Target()
        record = cls.report["records"][0]
        cls.rows = [(x["offset"], x["kind"], x["addend"], x["symbol"]) for x in record["source_relocations"]]
        cls.table = bytes.fromhex(record["exception_table"])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(windows=1, bytes=2561, raw_equal_bytes=2241, relocation_fields=80,
                                                non_relocation_bytes=2217, equal_non_relocation_bytes=2217))

    def test_any_changed_byte_is_rejected(self):
        masked = set()
        for row in self.report["records"][0]["relocations"]:
            masked |= set(range(row["offset"]-3 if row["kind"] == 22 else row["offset"], row["offset"]+4))
        for at in range(0, len(self.code), 7):
            if at not in masked:
                changed = self.code[:at]+bytes([self.code[at] ^ 1])+self.code[at+1:]
                with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                    packet.compare(self.target, packet.START, changed, self.rows, self.table, self.report["constants"])

    def test_other_exception_table_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "exception table"):
            packet.compare(self.target, packet.START, self.code, self.rows, self.table+b"\0", self.report["constants"])

    def test_sender_drop_and_payload_destinations(self):
        found = {o["symbol"].split("17h")[0]: o.get("destination") for o in self.report["records"][0]["operands"]}
        self.assertEqual(found["_ZN6driver5chans6drive228_$u7b$$u7b$closure$u7d$$u7d$"], "0x4fca1c0")
        self.assertEqual(found["_ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$5close"], "0x581b8c0")
        tls = {o["tls_offset"] for o in self.report["records"][0]["operands"] if "tls_offset" in o}
        self.assertEqual(tls, {-0x1180, -0x488})

    def test_registry_row(self):
        rows = [w for w in load_registry(ROOT)["windows"] if w["start"] < 0x4f1cfa1 and w["end"] > 0x4f1c5a0
                and w.get("target") == "node115"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["id"], row["component"], row["start"], row["end"]),
                         ("node115-foundation-lock-sender-scope-4f1c5a0", "foundation", 0x4f1c5a0, 0x4f1cfa1))
        row = row.get("prior_candidate") or row
        self.assertEqual(row["source"]["path"], "research/work-items/RE-001-node115-foundation-lock-sender-scope/body.bin")
        self.assertEqual(row["relocations"]["pointer"], ["records", 0, "relocations"])


if __name__ == "__main__":
    unittest.main()
