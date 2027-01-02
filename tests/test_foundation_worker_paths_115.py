"""Authenticate the worker handoff, monitor polls and panic cleanup across four #115 builds."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest


class WorkerPaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = load_image()
        cls.rows = {}
        for name in ("supervision", "worker", "production", "handoff"):
            packet = ROOT / "research/work-items" / ("RE-001-node115-foundation-" + name)
            doc = json.loads((packet / "records.json").read_bytes())
            if doc["target_sha256"] != SHA256:
                raise ValueError("wrong worker build")
            source = bytes.fromhex((packet / "rebuilt.hex").read_text(encoding='utf-8'))
            for row in doc["records"]:
                off = row["source_offset"]
                cls.rows[row["start"]] = row, source[off:off + row["source_size"]]

    def read(self, address, size):
        start = self.im.offset(address)
        self.assertEqual(self.im.offset(address + size - 1), start + size - 1)
        return self.im.blob[start:start + size]

    def test_six_owned_bodies_and_all_operands(self):
        owned = {a for a, (r, _) in self.rows.items() if r["dependency"] is None}
        self.assertEqual(owned, {0x1534ed0, 0x15d60b0, 0x15d63c0, 0x15d6730, 0x15ec6e0, 0x15eccb0})
        total = raw = fields = 0
        for a in sorted(owned):
            row, source = self.rows[a]
            self.assertEqual(self.im.exact_fde(a), (a, a + len(source)))
            target = self.read(a, len(source))
            self.assertEqual(digest(source), row["source_body_sha256"])
            self.assertEqual(digest(target), row["target_body_sha256"])
            result = compare(source, target, row["relocations"])
            self.assertTrue(result["relocation_qualified"])
            total += len(source)
            raw += result["raw_equal_bytes"]
            # These destinations are target-selected. Check the placement calculation
            # separately from the relocation-masked comparison, including interior LEAs.
            placed = bytearray(source)
            for rel, binding in zip(row["relocations"], row["bindings"], strict=True):
                i = rel["offset"]
                self.assertEqual(binding["offset"], i)
                self.assertEqual(placed[i:i+4], bytes(4))
                if rel["kind"] == 22:
                    self.assertEqual((a, i, rel["relaxation"]), (0x15d63c0, 42, "gottpoff-ie-le"))
                    self.assertEqual(placed[i-3:i], bytes.fromhex("488b05"))
                    placed[i-3:i] = bytes.fromhex("48c7c0")
                    # std::thread::current::init_current has its own %fs offset.
                    init = self.read(0x5c9d206, 15)
                    self.assertEqual(init[:3] + init[7:], bytes.fromhex("49c7c66449c70601000000"))
                    delta, = struct.unpack_from("<i", init, 3)
                    self.assertEqual((binding["tls_displacement"], delta), (-0x428, -0x428))
                else:
                    self.assertIn(rel["kind"], (2, 4, 9))
                    delta = binding["destination"] - (a + i + 4)
                struct.pack_into("<i", placed, i, delta)
                fields += 1
            self.assertEqual(placed, target)
        self.assertEqual((total, raw, fields), (6254, 5410, 225))

    def test_plain_and_instrumented_poll_paths(self):
        def edge(parent, pc, opcode):
            n = len(opcode) + 4
            self.assertEqual(self.im.fde(pc), self.im.exact_fde(parent))
            code = self.read(pc, n)
            self.assertEqual(code[:-4], opcode)
            return pc + n + int.from_bytes(code[-4:], "little", signed=True)

        for field, spawn_site, table_site, harness_site, poll_site, expected in (
            (773, 0x15c9614, 0x1602481, 0x147a708, 0x15feb33, 0x15ec6e0),
            (1190, 0x15ca4d0, 0x16021a4, 0x147dbd8, 0x15fdb87, 0x15eccb0),
        ):
            launch = edge(0x15d6730, 0x15d6730 + field - 1, b"\xe8")
            allocation = edge(launch, spawn_site, b"\xe8")
            table = edge(allocation, table_site, bytes.fromhex("488d05"))
            thunk = self.im.relative()[table]
            harness = edge(thunk, thunk, b"\xe9")
            core = edge(harness, harness_site, b"\xe8")
            self.assertEqual(edge(core, poll_site, b"\xe8"), expected)
        for owner, field in ((0x15d6730, 1266), (0x15d63c0, 509)):
            self.assertEqual(edge(owner, owner + field - 1, b"\xe8"), 0x15d60b0)

    def test_local_panic_counter_cleanup(self):
        check = self.read(0x5c9f140, 10)
        self.assertEqual(check, bytes.fromhex("6448833c25a0fbffff00"))
        base, = struct.unpack_from("<i", check, 5)
        for address, offset in ((0x15b8e40, 349), (0x15b8cd0, 324), (0x15b91d0, 316)):
            row, source = self.rows[address]
            ops = [(r["offset"], r["tls_offset"], r["addend"]) for r in row["relocations"]
                   if r["kind"] == 23]
            self.assertEqual(ops, [(offset, base, 0), (offset + 8, base, 8)])
            start = offset - 5
            code = bytearray.fromhex("6448ff0c250000000064c604250000000000")
            self.assertEqual(source[start:start+18], code)
            for i, tls, addend in ops:
                struct.pack_into("<i", code, i-start, tls + addend)
            self.assertEqual(self.read(address + start, 18), code)
