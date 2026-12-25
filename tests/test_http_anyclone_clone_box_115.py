import json
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3928-http-anyclone-clone-box"


def load(name):
    spec = importlib.util.spec_from_file_location(f"http_anyclone_{name}", PACKET / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify, register = load("verify"), load("register")


class HttpAnyCloneCloneBoxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = verify.Target()

    def test_records(self):
        verify.recheck(self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), verify.base.image_of(self.proof["models"]))
        self.assertEqual([(r["start"], r["end"]) for r in self.proof["records"]], [(0x25EBD70, 0x25EBDAA)])

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        self.assertEqual(list(register.rows(self.proof, rel)), [])
        self.assertFalse((ROOT / register.SHARD).exists())
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertNotIn(register.SHARD, index["shards"])
        withdrawn = json.loads((PACKET / "withdrawn.json").read_text())["withdrawn"]
        self.assertEqual([w["start"] for w in withdrawn], ["0x25ebd70"])

    def test_reject_changed_bytes(self):
        r = self.proof["records"][0]
        m, code = self.proof["models"][0], self.target.code(r["start"])
        masked = {f["offset"] + j for f in m["fields"] for j in range(4)}
        for at in range(len(code)):
            if at not in masked:
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
                self.assertIsNone(verify.match(m, bad, r["start"], self.target.image))


if __name__ == "__main__":
    unittest.main()
