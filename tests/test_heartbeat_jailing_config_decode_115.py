import json
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3928-heartbeat-jailing-config-decode"


def load(name):
    spec = importlib.util.spec_from_file_location(f"heartbeat_jailing_{name}", PACKET / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify, register = load("verify"), load("register")


class HeartbeatJailingDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = verify.Target()

    def test_records(self):
        verify.recheck(self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), verify.base.image_of(self.proof["models"]))
        self.assertEqual(sorted((r["start"], r["end"]) for r in self.proof["records"]),
                         [(0x4838E90, 0x483901A), (0x4AEEDC0, 0x4AEFFF4)])

    def test_registry(self):
        rel = PACKET.relative_to(ROOT).as_posix()
        live_ws = json.loads((ROOT / register.SHARD).read_text())["windows"]
        want_ws = list(register.rows(self.proof, rel))
        self.assertEqual(len(live_ws), len(want_ws))
        for lw, ww in zip(live_ws, want_ws):
            cur = lw
            while cur != ww and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, ww)
            self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]),
                             (ww["start"], ww["end"], ww["target_body_sha256"]))

    def test_reject_changed_bytes(self):
        for r in self.proof["records"]:
            m, code = self.proof["models"][r["model"]], self.target.code(r["start"])
            masked = {f["offset"] + j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 11):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
                    self.assertIsNone(verify.match(m, bad, r["start"], self.target.image))

    def test_reject_other_extent(self):
        """The visit_seq model does not match the neighbouring oracle_hip3 Template reader of the same family."""
        r = next(r for r in self.proof["records"] if r["start"] == 0x4838E90)
        m = self.proof["models"][r["model"]]
        other = 0x48389B0
        code = self.target.code(other)
        self.assertTrue(len(code) != len(m["body"]) // 2 or verify.match(m, code, other, self.target.image) is None)


if __name__ == "__main__":
    unittest.main()
