"""Replay and negative controls for the published transport gap at #3911."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-006-i3911-transport-scope-placement"
spec = importlib.util.spec_from_file_location("scope_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class TransportScope(unittest.TestCase):
    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
    def test_replay(self):
        v.replay()

    def test_nonzero_placeholder(self):
        with self.assertRaisesRegex(ValueError, "placeholder"):
            v.place(100, b"\0\1\0\0", [(0, 4, -4)], [[0, 4, "0xc8"]], {}, {200: 4})

    def test_own_body_cannot_be_its_peer(self):
        with self.assertRaisesRegex(ValueError, "self reference"):
            v.place(100, bytes(4), [(0, 4, -4)], [[0, 4, ["0x64", 0]]], {}, {200: 4})

    def test_wrong_kind(self):
        with self.assertRaisesRegex(ValueError, "binding type"):
            v.place(100, bytes(4), [(0, 4, -4)], [[0, 4, "0xc8"]], {}, {200: 9})

    def test_changed_addend(self):
        with self.assertRaisesRegex(ValueError, "compiler field"):
            v.place(100, bytes(4), [(0, 2, 20)], [[0, 2, "0xc8"]], {}, {200: 2})

    def test_wrong_peer_slot_changes_the_call(self):
        args = (100, bytes(4), [(0, 9, -4)], [[0, 9, ["0x80", 2]]])
        allowed = {200: 9, 208: 9}
        a, _ = v.place(*args, {("0x80", 2, 9): 200}, allowed)
        b, _ = v.place(*args, {("0x80", 2, 9): 208}, allowed)
        self.assertEqual(int.from_bytes(a, "little", signed=True), 96)
        self.assertEqual(int.from_bytes(b, "little", signed=True), 104)

    def test_without_own_body(self):
        records = json.loads((HERE / "plan.json").read_bytes())["records"]
        compiler = v.compiler_fields(records)
        report = json.loads((HERE / "records.json").read_bytes())["records"]
        self.assertEqual(len({r["address"] for r in records}), len(records),
                         "duplicate plan address")
        self.assertEqual(len({r["id"] for r in records}), len(records),
                         "duplicate plan id")
        shapes = [(int(r["address"], 16), item["bytes"], compiler[r["address"]])
                  for r, item in zip(records, report, strict=True)]
        selected = v.select(shapes)
        self.assertEqual(len(selected), 144)
        self.assertEqual(selected, v.select(list(reversed(shapes))))

        # Synthetic peer words make the expected address derivable from the
        # donor location alone. No target or stored destination enters select.
        for rec, (start, length, fields) in zip(records, shapes, strict=True):
            def reader(at, size):
                self.assertEqual(size, 4)
                self.assertTrue(at+size <= start or at >= start+length)
                return bytes(4)
            chosen = v.choose_fields(start, fields, selected, rec["fields"])
            values = v.read_peers(start, chosen, reader)
            for (addr, offset, _), value in values.items():
                self.assertEqual(value, int(addr, 16)+offset+4)

    def test_alternate_peer_is_not_accepted(self):
        selected = {(100, 0): (200, 8)}
        for ref in (["0xc8", 12], "0x1234"):
            with self.assertRaisesRegex(ValueError, "different peer"):
                v.choose_fields(100, [(0, 4, -4)], selected, [[0, 4, ref]])

    def test_registry_retains_source(self):
        plan = json.loads((HERE / "plan.json").read_bytes())["records"]
        data = (HERE / "placed.bin").read_bytes()
        self.assertEqual(len(plan), 28)
        self.assertEqual(sum(len(r["fields"]) for r in plan), 177)
        self.assertEqual(sum(isinstance(ref, list) for r in plan for _, _, ref in r["fields"]), 144)
        for shard in {r["shard"] for r in plan}:
            windows = json.loads((ROOT / "research/byte-windows" / shard).read_bytes())["windows"]
            for rec in (r for r in plan if r["shard"] == shard):
                row, = [w for w in windows if w["id"] == rec["id"]]
                self.assertEqual(row["prior_candidate"]["source"], rec["source"])
                self.assertEqual(row["prior_candidate"]["relocations"], rec["relocations"])
                self.assertEqual(row["dependency"], row["prior_candidate"]["dependency"])
                self.assertEqual(row["component"], row["prior_candidate"]["component"])
                self.assertFalse(row.get("relocations"))
                src = row["source"]
                self.assertTrue(0 <= src["offset"]
                                and src["offset"]+src["length"] <= len(data),
                                "source slice outside placed.bin")
                self.assertEqual(src["path"], (HERE / "placed.bin").relative_to(ROOT).as_posix())
                self.assertEqual(row["target_body_sha256"], v.digest(data[src["offset"]:src["offset"]+src["length"]]))


if __name__ == "__main__":
    unittest.main()
