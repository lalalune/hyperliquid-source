import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-paramtype-display"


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


class ParamTypeDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = replay.base.readers.Image()

    def code(self, start, end):
        return self.image.read(start, end - start, ".text")

    def test_record(self):
        replay.recheck(self.proof, self.image)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), bytes.fromhex(self.proof["model"]["body"]))

    def test_record_owner(self):
        r, = self.proof["records"]
        for bad in (None, 1, -1):
            with self.assertRaisesRegex(ValueError, "shared body offset"):
                replay.recheck(dict(self.proof, records=[dict(r, source_offset=bad)]), self.image)

    def test_writer_partitions(self):
        writers = json.loads((PACKET / "writer-models.json").read_bytes())
        self.assertEqual(set(writers), {"1", "16"})
        for units, size in (("1", 1266), ("16", 1137)):
            writer = writers[units]
            self.assertEqual(len(bytes.fromhex(writer["body"])), size)
            expected = replay.writer_check(self.proof, writer, writers, self.image)
            edge, = [c for c in expected["records"][0]["callees"] if c["role"] == replay.WRITER]
            self.assertIs(edge["equal"], units == "16")
        self.assertEqual(json.loads((PACKET / "records.json").read_bytes()), self.proof)

    def test_writer_corruption(self):
        writer = json.loads((PACKET / "writer-models.json").read_bytes())["16"]
        body = bytearray.fromhex(writer["body"])
        fields = {f["offset"] + j for f in writer["fields"] for j in range(4)}
        self.assertEqual(len(fields), 44 * 4)
        for i in range(len(body)):
            if i not in fields:
                body[i] ^= 1
                self.assertFalse(replay.writer_matches(dict(writer, body=body.hex()), self.image))
                body[i] ^= 1

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        self.assertEqual(json.loads((ROOT / register.SHARD).read_text())["windows"], register.windows(rel))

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
            self.assertEqual(sorted(set(edges)), [("<String as Display>::fmt", 0x169cb40),
                                                  ("<Writer>::write_for_abi", 0x169d050),
                                                  ("_Unwind_Resume", 0x63f0a50), ("_rjem_sdallocx", 0x635de30),
                                                  ("write", 0x1680500)])


if __name__ == "__main__":
    unittest.main()
