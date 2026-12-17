"""Static #115 root-worker and descriptor corruption controls."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-root-dispatch"
spec = importlib.util.spec_from_file_location("storage_dispatch", PACKET / "rebuild.py")
r = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(PACKET))
spec.loader.exec_module(r)
sys.path.pop(0)  # tools
sys.path.pop(0)  # packet
m = r.m


class RootDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read, cls.frames, cls.slots = m.read_image()
        cls.read = staticmethod(read)
        cls.expected = json.loads((PACKET / "records.json").read_bytes())
        cls.worker = cls.expected.pop("worker")

    def test_exact_fde_and_shard(self):
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        native = self.read(".text", r.START, self.frames[r.START] - r.START)
        r.verify_body(body, native)
        self.assertEqual(self.worker["end"], self.frames[r.START])
        self.assertEqual(self.worker["start"], r.START)
        self.assertEqual(self.worker["target_body_sha256"], m.sha(native))
        self.assertEqual(self.worker["source_body_sha256"], m.sha(body))
        self.assertEqual(self.worker["relocations"], [])
        self.assertEqual(json.loads(r.SHARD.read_bytes()), r.shard(self.worker))
        for pos in range(len(body)):
            bad = bytearray(body)
            bad[pos] ^= 1
            with self.assertRaises(ValueError):
                r.verify_body(bad, native)
        with self.assertRaises(ValueError):
            r.verify_body(body[:-1], native[:-1])

    def test_all_descriptors(self):
        self.assertEqual(m.collect(self.read, self.frames, self.slots), self.expected)
        rows = self.expected["rows"]
        self.assertEqual([j for row in rows for j in row["captures"]], list(range(74)))
        self.assertEqual(len({row["table"] for row in rows}), 45)
        for key in ("visitor", "constructor"):
            self.assertEqual(rows[17][key], rows[24][key])
        self.assertNotEqual(rows[17]["table"], rows[24]["table"])

    def test_wrong_method_and_wrong_callee(self):
        rows = self.expected["rows"]
        for offset, method in ((24, "visitor"), (32, "constructor")):
            wrong = self.slots.copy()
            wrong[rows[0]["table"] + offset] = next(
                row[method] for row in rows if row[method] != rows[0][method])
            self.assertNotEqual(m.collect(self.read, self.frames, wrong), self.expected)
        for call in self.expected["calls"]:
            def damaged(section, address, length):
                data = self.read(section, address, length)
                return b"\x00" + data[1:] if address == call["site"] else data
            with self.assertRaises(ValueError):
                m.collect(damaged, self.frames, self.slots)

    def test_wrong_count_pointer_or_slice_length(self):
        for addr in (0x2B7FC1E, 0x2B7FC46, 0x2B7FC52):
            code = bytearray(self.read(".text", m.START, m.END - m.START))
            code[addr - m.START] ^= 1
            with self.assertRaises((ValueError, KeyError)):
                m.decode(code)
