"""Stored-exhibit and FDE controls for tools/node115_lu_workers.py."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import node115_lu_workers as V


def stored(name):
    with open(os.path.join(V.PACKET_DIR, name), encoding="utf-8") as f:
        return f.read()


class ExhibitRowTests(unittest.TestCase):
    def test_rows_show_the_hex_exhibit(self):
        for name, start, end, _ in V.EXCERPTS:
            shown = V.exhibit_bytes(
                stored(name + ".objdump.txt").splitlines(), start)
            self.assertEqual(shown, bytes.fromhex(stored(name + ".hex")), name)
            self.assertEqual(len(shown), end - start, name)

    def test_changed_rows_are_caught(self):
        name, start, _, _ = V.EXCERPTS[0]
        rows = stored(name + ".objdump.txt").splitlines()
        raw = bytes.fromhex(stored(name + ".hex"))
        # A changed byte changes the result; a dropped, repeated or
        # reordered row breaks the address run.
        changed = [rows[0].replace("fa", "fb", 1)] + rows[1:]
        self.assertNotEqual(V.exhibit_bytes(changed, start), raw)
        self.assertNotEqual(V.exhibit_bytes(rows[:-1], start), raw)
        for bad in (rows[1:], rows[:1] + rows, rows[1::-1] + rows[2:],
                    ["not a row"] + rows):
            with self.assertRaises(ValueError):
                V.exhibit_bytes(bad, start)


class ImageTests(unittest.TestCase):
    def test_run_checks_with_and_without_the_recorded_fdes(self):
        data = V.load_binary()
        self.assertEqual(V.run_checks(data)[0], [])
        with mock.patch.object(V, "FDE_RANGES", [(0x63C19A0, 0x63C1AF3)]):
            self.assertEqual(V.run_checks(data)[0],
                             ["no FDE 0x63c19a0..0x63c1af3"])


if __name__ == "__main__":
    unittest.main()
