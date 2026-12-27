"""Controls on complete #115 listen poll extents."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-bind-poll-consumers"
spec = importlib.util.spec_from_file_location("listen_poll", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class ListenerPoll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image = v.uc.load_target()
        cls.body = image.body(v.B, 2722)
        cls.sites = image.frame(v.B)["sites"]
        cls.raw = (PACKET / "linuxpair.bin").read_bytes()
        cls.meta = json.loads((PACKET / "linuxpair.json").read_bytes())

    def test_replay(self):
        self.assertEqual(v.report(), json.loads((PACKET / "records.json").read_bytes()))

    def test_state(self):
        bad = bytearray(self.raw)
        bad[0x91] ^= 1
        with self.assertRaisesRegex(ValueError, "descriptor"):
            v.compare(self.body, self.sites, bad, self.meta)

    def test_missing_relocation(self):
        with self.assertRaisesRegex(ValueError, "relocations"):
            v.compare(self.body, self.sites, self.raw, dict(self.meta, refs=self.meta["refs"][1:]))

    def test_relocation_semantics(self):
        for column in (1, 2):
            refs = [list(f) for f in self.meta["refs"]]
            refs[0][column] += 1
            with self.subTest(column=column), self.assertRaisesRegex(ValueError, "kind or addend"):
                v.compare(self.body, self.sites, self.raw, dict(self.meta, refs=refs))

    def test_consumer_move(self):
        wild = bytearray((PACKET / "linuxwild.bin").read_bytes())
        meta = json.loads((PACKET / "linuxwild.json").read_bytes())
        wild[0x99d] ^= 1
        with self.assertRaisesRegex(ValueError, "return move"):
            v.consumers((v.decode(wild), meta), (v.decode(self.raw), self.meta))

    def test_consumer_site(self):
        wild = (PACKET / "linuxwild.bin").read_bytes()
        meta = json.loads((PACKET / "linuxwild.json").read_bytes())
        meta["sites"][-1][-1] += 1
        with self.assertRaisesRegex(ValueError, "consumer sites"):
            v.consumers((v.decode(wild), meta), (v.decode(self.raw), self.meta))

    def test_unwind(self):
        with self.assertRaisesRegex(ValueError, "landing pads"):
            v.compare(self.body, self.sites, self.raw, dict(self.meta, sites=self.meta["sites"][1:]))

    def test_branch(self):
        code = v.decode(self.raw)
        branch = next(i for i in code if i.mnemonic == "jne" and i.imm_size == 4)
        bad = bytearray(self.raw)
        bad[branch.address+branch.imm_offset:branch.address+branch.size] = bytes(4)
        with self.assertRaisesRegex(ValueError, "branch ordinal"):
            v.compare(self.body, self.sites, bad, self.meta)
