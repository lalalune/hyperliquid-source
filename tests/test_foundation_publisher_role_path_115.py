import json
from pathlib import Path
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-publisher-role-path"


def load():
    sys.path.insert(0, str(PACKET))
    try:
        import register
        import replay
        return replay, register
    finally:
        sys.path.remove(str(PACKET))
        for name in ("register", "replay"):
            sys.modules.pop(name, None)


replay, register = load()


class PublisherRolePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = replay.base.readers.Image()
        cls.code = cls.image.read(replay.START, replay.END - replay.START, ".text")

    def test_record(self):
        replay.recheck(self.proof, self.image)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), bytes.fromhex(self.proof["model"]["body"]))

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        rows = json.loads((ROOT / register.SHARD).read_text())["windows"]
        self.assertEqual(packet_rows(ROOT, rows, PACKET.name), [register.window(rel)])

    def test_reject_changed_bytes(self):
        m = self.proof["model"]
        masked = {f["offset"] + j for f in m["fields"] for j in range(4)}
        for at in range(0, len(self.code), 7):
            if at not in masked:
                bad = self.code[:at] + bytes([self.code[at] ^ 1]) + self.code[at + 1:]
                self.assertIsNone(replay.match(m, bad, replay.START, self.image))

    def test_reject_another_callee(self):
        """The NodeRole formatter slot must hold NodeRole's formatter, not u64's."""
        m = json.loads(json.dumps(self.proof["model"]))
        for f in m["fields"]:
            if f.get("role") == "<NodeRole as Display>::fmt":
                f["role"] = "<u64 as Display>::fmt"
        edges = replay.match(m, self.code, replay.START, self.image)
        targets = {}
        for role, at in edges:
            targets.setdefault(role, set()).add(at)
        self.assertEqual(len(targets["<u64 as Display>::fmt"]), 2)
        with self.assertRaises(BaseException):
            replay.recheck(dict(self.proof, model=m), self.image)

    def test_one_target_per_callee(self):
        edges = replay.match(self.proof["model"], self.code, replay.START, self.image)
        targets = {}
        for role, at in edges:
            targets.setdefault(role, set()).add(at)
        self.assertTrue(all(len(v) == 1 for v in targets.values()))
        self.assertEqual(targets["<NodeRole as Display>::fmt"], {0x1553730})


if __name__ == "__main__":
    unittest.main()
