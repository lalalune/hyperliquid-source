"""Controls for the caller-range, xor-placement and panic-relocation checks
in tools/node115_lu_grant_callers.py."""
import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_grant_callers as subject


class CallerRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = subject.DEFAULT_BINARY.read_bytes()

    def refuse_records(self, edit, message):
        with tempfile.TemporaryDirectory() as folder:
            packet = Path(folder) / "packet"
            shutil.copytree(subject.PACKET, packet)
            path = packet / "records.json"
            record = json.loads(path.read_text(encoding='utf-8'))
            edit(record)
            path.write_text(json.dumps(record), encoding='utf-8')
            with patch.object(subject, "PACKET", packet):
                with self.assertRaisesRegex(ValueError, message):
                    subject.verify(self.data)

    def test_caller_range_must_be_an_eh_frame_extent(self):
        def shorten(record):
            ends = record["census"]["fde_ends"]
            ends["0x1546aa0"] = hex(int(ends["0x1546aa0"], 16) - 1)
        self.refuse_records(shorten, "not an .eh_frame extent: 0x1546aa0")

    def test_dropped_caller_rejected(self):
        self.refuse_records(lambda record: record["census"]["caller_fdes"].pop(),
                            "caller FDE count changed: 25")

    def test_site_must_lie_in_a_caller_range(self):
        # A real extent that is not a caller (the grant FDE) replaces one that is.
        end = next(f["end"] for f in subject.eh_frame_records(self.data)[1]
                   if f["start"] == subject.GRANT_FDE)

        def swap(record):
            census = record["census"]
            census["caller_fdes"][0] = hex(subject.GRANT_FDE)
            census["fde_ends"][hex(subject.GRANT_FDE)] = hex(end)
        self.refuse_records(swap, "site outside the caller FDEs: 0x15471e3")

    def test_xor_of_another_site_rejected(self):
        def borrow(record):
            record["sites"][0]["xor_addr"] = record["sites"][1]["xor_addr"]
        self.refuse_records(borrow, "site xor misplaced: 0x15471e3")

    def test_panic_file_relocation_rejected(self):
        entry = struct.pack("<QQq", 0x649CC08, 8, 0x4402CD)
        self.assertEqual(self.data.count(entry), 1)
        bad = self.data.replace(entry, struct.pack("<QQq", 0x649CC08, 8, 0x4402CE))
        with patch.object(subject, "BINARY_SHA256", hashlib.sha256(bad).hexdigest()):
            with self.assertRaisesRegex(ValueError, "panic location relocation changed"):
                subject.verify(bad)


if __name__ == "__main__":
    unittest.main()
