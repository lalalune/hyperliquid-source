"""Withheld-copy checks for RE-008 #3928."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3928-withdrawal-relocation-fields"
spec = importlib.util.spec_from_file_location("withdrawal_fields", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class WithdrawalFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw, cls.refs, records = v.load()
        cls.ctx = v.Context(cls.image, records)
        cls.blob = (HERE / "placed.bin").read_bytes()
        cls.doc = json.loads((HERE / "records.json").read_bytes())
        cls.peers = {a: cls.image.body(a, v.SIZE) for a in v.STARTS[1:]}

    def test_all_predictions(self):
        for i, start in enumerate(v.STARTS):
            at = start-self.ctx.base
            self.assertEqual(self.ctx.text[at:at+v.SIZE], bytes(v.SIZE))
            peers = {p: self.image.body(p, v.SIZE) for p in v.STARTS if p != start}
            out, report = v.predict(self.ctx, i, self.raw, self.refs, peers)
            self.assertEqual(report, self.doc["records"][i]["fields"])
            self.assertEqual(out, self.image.body(start, v.SIZE))
            self.assertEqual(out, self.blob[v.SIZE*i:v.SIZE*(i+1)])

    def test_own_body_refused(self):
        with self.assertRaisesRegex(ValueError, "held out"):
            v.predict(self.ctx, 0, self.raw, self.refs, {**self.peers, v.STARTS[0]: self.raw})

    def test_wrong_table(self):
        peers = self.peers.copy()
        changed = bytearray(peers[v.STARTS[1]])
        changed[138] ^= 4
        peers[v.STARTS[1]] = bytes(changed)
        with self.assertRaisesRegex(ValueError, "peer tables"):
            v.predict(self.ctx, 0, self.raw, self.refs, peers)

    def test_missing_training(self):
        ctx = copy.copy(self.ctx)
        ctx.train = {(kind, add): {} for kind, add in self.ctx.train}
        with self.assertRaisesRegex(ValueError, "training ambiguity"):
            v.predict(ctx, 0, self.raw, self.refs, self.peers)

    def test_exclusion_matters(self):
        ctx = copy.copy(self.ctx)
        ctx.incoming = set()
        for pos in (716, 814, 1650):
            targets = [v.destination(data, addr, pos, -4) for addr, data in self.peers.items()]
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "visitor ambiguity"):
                ctx.visitor(pos, targets)

    def test_formatter_width(self):
        ctx = copy.copy(self.ctx)
        ctx.text = bytearray(self.ctx.text)
        for pos in (716, 4433):
            known = [v.destination(data, addr, pos, -4) for addr, data in self.peers.items()]
            table = ctx.addr(known[0]+v.VISITORS[pos])
            at = int(ctx.slots[table+24], 16)-ctx.base+19
            ctx.text[at] ^= 1
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "formatter text"):
                ctx.visitor(pos, known)
            ctx.text[at] ^= 1

    def test_nonfield_not_copied(self):
        changed = bytearray(self.raw)
        changed[1] ^= 1
        placed, _ = v.predict(self.ctx, 0, bytes(changed), self.refs, self.peers)
        target = self.image.body(v.STARTS[0], v.SIZE)
        self.assertEqual([i for i, (x, y) in enumerate(zip(target, placed)) if x != y], [1])


if __name__ == "__main__":
    unittest.main()
