"""Recheck both TLS identities and the compiler's data references."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i11390-log-context-tls")
spec = spec_from_file_location("log_context_tls", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class LogContextTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.rec = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.rec["raw"])
        cls.fields = cls.rec["fields"]

    def test_placement(self):
        r.context(self.image)
        disp = r.witness(self.image)
        self.assertEqual(self.rec["tls_offset"], disp)
        self.assertEqual(self.rec["bindings"], list(map(list, r.BINDINGS)))
        placed = r.place(self.raw, self.fields, disp)
        self.assertEqual(placed, self.image.body(r.VA, r.SIZE))
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(r.digest(self.raw), self.rec["raw_sha256"])
        self.assertEqual(r.digest(placed), self.rec["placed_sha256"])
        self.assertEqual(r.digest((PACKET / "context.rs").read_bytes()), self.rec["source_sha256"])
        counts = r.compare(self.raw, placed, self.fields)
        self.assertEqual((counts["raw_equal_bytes"], counts["equal_non_relocation_bytes"]), (252, 245))

    def test_reject_wrong_slot_and_operands(self):
        with self.assertRaisesRegex(ValueError, "TLS template"):
            r.place(self.raw, self.fields, -0x518)
        for i, key, value in ((0, "relaxation", "tlsgd-gd-ie"), (1, "offset", 104),
                              (1, "symbol", "other"), (3, "addend", -4), (7, "kind", 9)):
            fields = deepcopy(self.fields)
            fields[i][key] = value
            with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                r.place(self.raw, fields, -0x450)

    def test_all_template_positions(self):
        for i in range(91, 107):
            raw = bytearray(self.raw)
            raw[i] ^= 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "TLS template"):
                r.place(raw, self.fields, -0x450)

    def test_literal_and_frame(self):
        r.check_data(self.image, self.rec["data"])
        bad = deepcopy(self.rec["data"])
        bad["282"]["links"]["0"] = "00"
        with self.assertRaises(ValueError):
            r.check_data(self.image, bad)
        frame = dict(self.rec["frame"])
        for key in ("cie", "cfa"):
            frame[key] = bytes.fromhex(frame[key])
        target = self.image.frame(r.VA)
        r.check_frame(frame, target)
        with self.assertRaisesRegex(ValueError, "cfa"):
            r.check_frame({**frame, "cfa": b""}, target)


if __name__ == "__main__":
    unittest.main()
