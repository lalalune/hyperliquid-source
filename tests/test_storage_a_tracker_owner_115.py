"""RE-009 slot 32 tracker release, shared direct edges and unwind controls."""
import importlib.util
import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3910-a-tracker-owner"
spec = importlib.util.spec_from_file_location("owner", P / "verify_owner.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
MAP = "src/node115-base/src/l1_map.rs"
# Unchanged copy of the map these objects were built from. The live file has
# since gained pop_first and clear, which this probe does not use.
FROZEN_MAP = P.parent / "RE-002-node115-btree-row-maps/harness/src/l1_map.rs"


class Owner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = m.v.Image(m.ROOT / "artifacts/node/115/hl-node", target=True)
        cls.report = json.loads((P / "records.json").read_bytes())
        cls.raw = bytes.fromhex((P / "rebuilt.hex").read_text())
        # Every other input is still read live.
        pins = {**m.pins(), MAP: m.v.sha(FROZEN_MAP.read_bytes())}
        frozen = patch.object(m, "pins", return_value=pins)
        frozen.start()
        cls.addClassCleanup(frozen.stop)

    def test_owner_and_both_container_drops(self):
        m.replay(self.img, self.report, self.raw)
        rows = self.report["records"]
        self.assertEqual([(r["start"], r["end"]-r["start"], r["credited"]) for r in rows],
                         [(0x2C904B0, 136, True), (0x2931060, 108, False),
                          (0x2472A10, 201, False), (0x24FC440, 281, False)])
        # 3059dbfeea dropped this packet's shard: dep-rust-core-drop-glue.json already
        # registers 0x2c904b0 with the same extent and body, so the credit lives there.
        self.assertFalse(m.SHARD.exists())
        window, = m.shard(self.report)["windows"]
        sys.path.insert(0, str(m.ROOT / "tools"))
        from byte_progress import load_registry
        owners = [w for w in load_registry(m.ROOT)["windows"]
                  if w["start"] < window["end"] and w["end"] > window["start"]]
        self.assertEqual([(w["id"], w["start"], w["end"], w["target_body_sha256"]) for w in owners],
                         [("node115-dropglue-2c904b0", window["start"], window["end"],
                           window["target_body_sha256"])])
        self.assertEqual([x["offset"] for x in rows[0]["relocations"]],
                         [24, 53, 62, 91, 124, 132])
        self.assertEqual(rows[0]["comparison"]["equal_non_relocation_bytes"], 112)

    def test_single_bit_damage_in_all_four_bodies(self):
        for row in self.report["records"]:
            n, pos = row["end"] - row["start"], row["source_offset"]
            body = bytearray(self.img.read(".text", row["start"], n))
            for i in range(n):
                body[i] ^= 1
                with self.assertRaises(ValueError):
                    m.verify(self.img, row, self.raw[pos:pos+n], body)
                body[i] ^= 1

    def test_wrong_allocator_and_crossed_drop_paths(self):
        for slot in [0x644B6B8, 0x643DFB0, 0x64DF4A0]:
            with patch.dict(self.img.got, {slot: m.RING}), self.assertRaises(ValueError):
                m.replay(self.img, self.report, self.raw)
        tree, ring = self.report["records"][0]["relocations"][1:3]
        with patch.dict(tree, {"source_destination": ring["source_destination"]}):
            with self.assertRaisesRegex(ValueError, "Rust callee"):
                m.replay(self.img, self.report, self.raw)
