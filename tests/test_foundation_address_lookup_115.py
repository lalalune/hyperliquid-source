"""Static caller and synthetic-input controls for the #115 address lookup."""
from copy import deepcopy
import json
import lzma
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-001-i3906-address-lookup"
probe = runpy.run_path(str(HERE/"replay.py"))


class AddressLookup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())
        cls.trace = lzma.decompress((HERE/"trace.jsonl.xz").read_bytes())

    def changed(self, start, pc):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == start:
                i = next(probe["lib"]["decoder"]().disasm(bytes(data[pc-a:]), pc))
                data[pc-a+i.size-1] ^= 1
            return bytes(data)
        return Mock(wraps=self.image, body=body, slots=self.image.slots, data=self.image.data)

    def test_replay(self):
        report = probe["compare"](self.doc, self.image, self.trace)
        self.assertEqual(report, json.loads((HERE/"observed.json").read_bytes()))
        self.assertEqual(report["matrix"]["rows"], 3078)
        self.assertFalse(report["compiler"]["0x1562670"]["placed"])
        self.assertEqual(sum(r["target_size"] for r in report["compiler"].values() if r["placed"]), 1470)

    def test_file_layout_and_return_order(self):
        for a, pc, reason in ((0x1502320, 0x15023A0, "empty success"),
                              (0x1502320, 0x15023D6, "reader error"),
                              (0x1562670, 0x15627FA, "override dispatch"),
                              (0x1562670, 0x15639E7, "override cleanup"),
                              (0x150AD00, 0x150B084, "lookup caller"),
                              (0x26D4570, 0x26D4593, "returned public")):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, reason):
                probe["handoff"](self.changed(a, pc))

    def test_query_count_validity_and_group_size(self):
        for pc in (0x1562AE3, 0x1562BF5, 0x1562C1C, 0x1562C27, 0x156301E, 0x1563083,
                   0x156319E, 0x156334B, 0x1562ABE):
            with self.subTest(pc=hex(pc)), self.assertRaises(ValueError):
                probe["decisions"](self.changed(0x1562670, pc))

    def test_endpoint_order_and_slot(self):
        with self.assertRaisesRegex(ValueError, "endpoint order"):
            probe["evidence"](self.changed(0x1562670, 0x15628B4))
        image = Mock(wraps=self.image, data=self.image.data,
                     slots={**self.image.slots, 0x64E09D8: "0x1536720"})
        with self.assertRaisesRegex(ValueError, "slot"):
            probe["evidence"](image)

    def test_cache_critical_cleanups_are_distinct(self):
        def frame(a):
            f = deepcopy(self.image.frame(a))
            if a == 0x1562670:
                f["sites"] = [(lo, n, 0x3893-0x2670 if pad == 0x387E-0x2670 else pad, act)
                              for lo, n, pad, act in f["sites"]]
            return f
        with self.assertRaisesRegex(ValueError, "cleanup 0x1563508"):
            probe["handoff"](Mock(wraps=self.image, frame=frame))

    def test_reader_relocation_and_unwind(self):
        for key in ("addends", "frame", "body"):
            doc = deepcopy(self.doc)
            row = doc["rows"][1]
            if key == "frame":
                row[key]["cfa"] += "00"
            elif key == "body":
                row[key] = "00"+row[key][2:]
            else:
                row[key][0] += 4
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe["comparison"](doc, self.image)

    def test_event_order_and_outcomes(self):
        for token in (b"query ifconfig.me", b"n_endpoints=0", b"store root//", b"load root//",
                      b"warning using override", b"critical falling back", b"critical unable"):
            self.assertIn(token, self.trace)
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "case"):
                probe["matrix"](self.trace.replace(token, b"corrupt", 1), probe["decisions"](self.image))
