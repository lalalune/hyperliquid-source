"""Replay the client-value drop without invoking a compiler."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i11390-client-value-51c3c40")
spec = importlib.util.spec_from_file_location("client_value_51c3c40", PACKET / "check.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


class ClientValueTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.obj = cls.record["source"]
        cls.rows = c.prior()
        cls.image = c.load_target()

    def test_inputs_and_replay(self):
        self.assertEqual(self.record["inputs"], c.inputs())
        self.assertEqual(self.record["prior_sha256"], c.RECORDS)
        self.assertEqual(self.record["node_sha256"], c.SHA256)
        self.assertEqual(self.record["bindings"], c.plain(c.BINDINGS))
        self.assertEqual(self.record["calls"], c.plain(c.CALLS))
        self.assertEqual(self.record["target_frame"], c.plain(self.image.frame(c.START)))
        result = c.replay(self.obj, self.rows, self.image)
        self.assertEqual(result, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(c.digest(result), self.record["placed_sha256"])
        self.assertEqual(c.register(result), json.loads(Path(c.SHARD).read_bytes()))
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split()
            self.assertEqual(c.digest((PACKET / name).read_bytes()), expected)

    def test_exact_extent_and_unique_code(self):
        raw = bytes.fromhex(self.obj["raw"])
        fields = [(i, 4) for i in c.BINDINGS]
        starts = [s for s, frame in self.image.fdes.items() if frame["end"]-s == c.SIZE]
        self.assertEqual(len(starts), 49)
        self.assertEqual([s for s in starts if c.same_code(raw, fields, self.image.body(s, c.SIZE))],
                         [c.START])
        self.assertEqual(sum(x == y for x, y in zip(raw, self.image.body(c.START, c.SIZE))), 410)
        self.assertEqual(470-4*len(fields), 406)
        self.assertEqual(len(self.obj["frame"]["sites"]), 10)

    def test_unmodified_tokio(self):
        control = self.record["control"]
        self.assertEqual(control["size"], len(bytes.fromhex(control["raw"])))
        self.assertEqual(c.digest(bytes.fromhex(control["raw"])), control["sha256"])
        self.assertEqual((control["size"], len(control["fields"])), (390, 17))
        self.assertEqual([i for i, _, _, symbol in control["fields"] if "AtomicWaker4wake" in symbol], [54])
        with self.assertRaisesRegex(ValueError, "extent"):
            c.replay(control, self.rows, self.image)

    def test_all_relocations_matter(self):
        target = self.image.body(c.START, c.SIZE)
        for offset in c.BINDINGS:
            bindings = c.BINDINGS.copy()
            bindings[offset] += 1
            self.assertNotEqual(c.place(self.obj, bindings), target)
        swapped = {k: {0x64e4cb0: 0x64e4ca8, 0x64e4ca8: 0x64e4cb0}.get(v, v)
                   for k, v in c.BINDINGS.items()}
        self.assertNotEqual(c.place(self.obj, swapped), target)
        bad = deepcopy(self.obj)
        bad["fields"][1][-1] = bad["fields"][2][-1]
        with self.assertRaisesRegex(ValueError, "reference symbol"):
            c.replay(bad, self.rows, self.image)

    def test_call_sites_and_branch_destinations(self):
        for j in range(5):
            bad = deepcopy(self.rows)
            bad["sites"][str(c.START)][j][2] += 1
            with self.assertRaisesRegex(ValueError, "recorded callers"):
                c.verify_calls(bad, self.image)
        bad = deepcopy(self.rows)
        bad["windows"]["0x51e48d0"]["links"][0] += 1
        with self.assertRaisesRegex(ValueError, "destination"):
            c.replay(self.obj, bad, self.image)

    def test_unwind_corruption(self):
        for section in ("cie", "cfa", "lsda", "sites"):
            bad = deepcopy(self.obj)
            bad["frame"][section] = bad["frame"][section][:-1]
            with self.assertRaisesRegex(ValueError, "object unwind"):
                c.replay(bad, self.rows, self.image)
        for start in ("0x51c3c40", "0x51e48d0"):
            for field in ("source_hex", "target_hex", "lsda_hex"):
                bad = deepcopy(self.rows["windows"][start])
                bad["unwind"][field] = bad["unwind"][field][:-2]
                with self.assertRaises(ValueError):
                    c.verify_frame(bad, self.image)
