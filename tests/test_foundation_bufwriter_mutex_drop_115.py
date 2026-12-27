import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-bufwriter-mutex-drop"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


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


class BufWriterMutexDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = replay.base.readers.Image()

    def code(self, start, end):
        return self.image.read(start, end - start, ".text")

    def test_record(self):
        replay.recheck(self.proof, self.image)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), bytes.fromhex(self.proof["model"]["body"]))

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        self.assertEqual(as_registered(json.loads((ROOT / register.SHARD).read_text())["windows"], PACKET.name), register.windows(rel))

    def test_reject_changed_bytes(self):
        m = self.proof["model"]
        masked = {f["offset"] + j for f in m["fields"] for j in range(4)}
        for start, end in replay.WINDOWS:
            code = self.code(start, end)
            for at in range(0, len(code), 7):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
                    self.assertIsNone(replay.match(m, bad, start, self.image))

    def test_callees(self):
        for start, end in replay.WINDOWS:
            edges = replay.match(self.proof["model"], self.code(start, end), start, self.image)
            self.assertEqual(sorted(set(edges)), [("<BufWriter<File>>::flush_buf", 0x1533e80),
                                                  ("_Unwind_Resume", 0x63f0a50), ("_rjem_sdallocx", 0x635de30),
                                                  ("drop_in_place::<Error>", 0x1538380)])


if __name__ == "__main__":
    unittest.main()
