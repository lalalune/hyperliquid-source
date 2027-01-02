import json
from pathlib import Path
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-curl-output-once"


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


class CurlOutputOnceTests(unittest.TestCase):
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
        rows = json.loads((ROOT / register.SHARD).read_text(encoding='utf-8'))["windows"]
        self.assertEqual(packet_rows(ROOT, rows, PACKET.name), [register.window(rel)])

    def test_reject_changed_bytes(self):
        m = self.proof["model"]
        masked = {f["offset"] + j for f in m["fields"] for j in range(4)}
        for at in range(0, len(self.code), 7):
            if at not in masked:
                bad = self.code[:at] + bytes([self.code[at] ^ 1]) + self.code[at + 1:]
                self.assertIsNone(replay.match(m, bad, replay.START, self.image))

    def test_callees(self):
        edges = dict(replay.match(self.proof["model"], self.code, replay.START, self.image))
        self.assertEqual(edges["read"], 0x1536720)
        self.assertEqual(edges["remove_file_if_exists"], 0x1502b80)
        self.assertEqual(edges["drop_in_place::<Option<Cleanup<Temp>>>"], 0x15393c0)


if __name__ == "__main__":
    unittest.main()
