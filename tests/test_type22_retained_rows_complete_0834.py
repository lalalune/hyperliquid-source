import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-type22-delegates-115'
spec = importlib.util.spec_from_file_location('type22_verify_0834', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

class RetainedRowsComplete(unittest.TestCase):
    def test_vtables_deleted_duplicate_and_offset(self):
        rows = [["0x1000", str(i), hex(8 * i), hex(0x2000 + i), "n"]
                for i in range(43)]
        relocs = {0x1000 + 8 * i: 0x2000 + i for i in range(43)}
        self.assertIsNone(packet.vtables_mismatch(rows, relocs))
        # Deleting a row used to pass: only present rows were checked.
        self.assertIsNotNone(packet.vtables_mismatch(rows[:-1], relocs))
        dup = rows[:-1] + [rows[0]]
        self.assertIsNotNone(packet.vtables_mismatch(dup, relocs))
        # The offset column was bound to _off and ignored.
        bad = [list(r) for r in rows]
        bad[3][2] = "0x999"
        self.assertIsNotNone(packet.vtables_mismatch(bad, relocs))

    def test_literals_deleted_row(self):
        data = bytes(range(256)) * 4
        rows = [[hex(i), chr(i), "1", "r"] for i in range(13)]
        self.assertIsNone(packet.literals_mismatch(rows, data))
        self.assertIsNotNone(packet.literals_mismatch(rows[:-1], data))


if __name__ == '__main__':
    unittest.main()
