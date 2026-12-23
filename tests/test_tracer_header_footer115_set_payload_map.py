import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_header_footer115 as m


class _I(int):
    def __and__(self, other):
        return 0


class SetPayloadMapOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for payload_map, payload_type in ((True, 2), (0, True),
                                          (_I(8), 3), (0, _I(3)),
                                          ("0", 2), (0, "3"),
                                          (0.0, 2), (0, None)):
            with self.assertRaises(
                    ValueError, msg=repr((payload_map, payload_type))):
                m.set_payload_map(payload_map, payload_type)

    def test_well_formed_preserved(self):
        self.assertEqual(m.set_payload_map(0, 0), (1, True))
        self.assertEqual(m.set_payload_map(1, 0), (1, False))
        # u64 mask and mod-64 bts index preserved.
        self.assertEqual(m.set_payload_map(0, 65), (2, True))
        self.assertEqual(m.set_payload_map((1 << 64) + 4, 2), (4, True))


if __name__ == "__main__":
    unittest.main()
