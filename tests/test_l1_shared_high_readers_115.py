"""RE-001 #3914 upper nonce and NodeRole readers."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1shared-high-readers"
SPEC = importlib.util.spec_from_file_location("upper_str", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class StringVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.tag3.Image(v.tag3.NODE, True)
        cls.data = json.loads((PACKET / "records.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_tables_and_errors(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_bytes())
        windows = {w["start"]: w for w in shard["windows"]}
        seen = []
        for i, g in enumerate(self.data["groups"]):
            for r in g["records"]:
                pc = r["start"]
                seen.append(pc)
                variant = pc == v.ROLE_PC
                w = windows[pc]
                size, roles = v.GROUPS[g["symbol"]]
                self.assertEqual(w["end"], pc+size)
                orig = w
                while isinstance(orig, dict) and ROOT / orig["source"]["path"] != PACKET / "bodies.bin" and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual(ROOT / orig["source"]["path"], PACKET / "bodies.bin")
                offset = orig["source"]["offset"]
                self.assertEqual(offset, g["source_offset"])
                body = self.bodies[offset:offset+size]
                self.assertEqual(orig["source"]["body_sha256"], v.digest(body))
                self.assertEqual(ROOT / orig["relocations"]["path"], PACKET / "records.json")
                self.assertEqual(orig["relocations"]["pointer"], ["groups", i, "relocations"])
                target = self.node.function(pc, size)
                self.assertEqual(v.digest(target), r["target_body_sha256"])
                expected = r["target_refs"]
                refs = v.bindings(self.node, pc, target, g["linked_relocations"],
                                  roles, expected, False)
                if variant:
                    refs["dispatch"] = v.check_dispatch(self.node, pc, refs)
                self.assertEqual(refs, r["target_refs"])
                self.assertEqual(v.compare(body, target, g["relocations"]), r["comparison"])
                self.assertEqual(r["comparison"]["equal_non_relocation_bytes"], size-4*len(roles))
                err = self.node.function(refs["error"], 139 if variant or pc == 0x469a0e0 else 132)
                self.assertEqual(r["witnesses"]["error"]["target_sha256"], v.digest(err))
                corrupt = bytes([body[0]^1])+body[1:]
                self.assertFalse(v.compare(corrupt, target, g["relocations"])["relocation_qualified"])
        self.assertEqual(seen, [0x469a280, 0x50ba930, 0x57c3c90,
                                0x469a190, 0x50ba870, 0x469a0e0])

    def test_rejects_misdirection(self):
        self.assertEqual(v.controls(self.node, self.data), 82)

    def test_cleanup_endpoints(self):
        for slot, va in [(0x64df640, 0x141ca00), (0x64df4a0, 0x635de30)]:
            self.assertEqual(self.node.relative[slot], va)
        self.assertEqual(v.resume(self.node, 0x63f0a50), 0x64ee178)
        self.assertEqual(self.data['allocator']['target_sha256'],
                         v.digest(self.node.function(0x635de30, 165)))
        with self.assertRaises(ValueError):
            v.resume(self.node, 0x63f0a40)
        with self.assertRaises(ValueError):
            self.node.function(0x635de30, 152)
