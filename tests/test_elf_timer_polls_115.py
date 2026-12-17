import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-timer-polls"
spec = importlib.util.spec_from_file_location("timer_polls", PACKET / "replay.py")
timer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timer)


class TimerPollTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.archive = json.loads((PACKET.parent / "RE-012-node115-listen-bind/records.json").read_bytes())
        cls.targets = {r["start"]: bytes.fromhex(r["target"]) for r in cls.archive["supporting"]}

    def test_exact_fdes_and_tables(self):
        self.assertEqual(timer.replay(self.proof["objects"], self.bodies), self.proof)
        rows = self.proof["records"]
        self.assertEqual([r["start"] for r in rows], [0x2a90a50, 0x2c7f360, 0x5a2f760])
        self.assertEqual([len(r["tables"]) for r in rows], [2, 2, 1])
        self.assertEqual([r["comparison"]["equal_non_relocation_bytes"] for r in rows],
                         [847, 847, 700])

    def test_every_opcode_and_operand(self):
        for row in self.proof["records"]:
            target = self.targets[row["start"]]
            off = row["source_offset"]
            body = self.bodies[off:off+len(target)]
            fields = row["relocations"]
            with self.assertRaises(ValueError):
                timer.verify_body(body[:-1], target, fields)
            # Every field starts at zero in the object, every other byte must match.
            changed = bytearray(body)
            for i in range(len(body)):
                changed[i] ^= 1
                with self.assertRaises(ValueError):
                    timer.verify_body(bytes(changed), target, fields)
                changed[i] ^= 1
            for i in range(len(fields)):
                shifted = copy.deepcopy(fields)
                shifted[i]["offset"] += 1
                with self.assertRaises(ValueError):
                    timer.verify_body(body, target, shifted)

    def test_wrong_exception_entry(self):
        objects = copy.deepcopy(self.proof["objects"])
        obj = objects["inline"]
        obj["lsda"] = obj["control"]["lsda"]
        with self.assertRaisesRegex(ValueError, "exception table"):
            timer.replay(objects, self.bodies)

    def test_redirected_jump(self):
        objects = copy.deepcopy(self.proof["objects"])
        obj = objects["separate"]
        obj["jump_rela"][2]["addend"] += 1
        with self.assertRaisesRegex(ValueError, "jump destination"):
            timer.replay(objects, self.bodies)
