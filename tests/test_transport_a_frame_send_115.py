"""Frame channel caller, helper, rollback and relocation controls for #115."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-a-frame-send"
with patch.object(sys, "path", [str(HERE), *sys.path]), patch.dict(sys.modules):
    for name in ("proof", "replay", "verify"):
        sys.modules.pop(name, None)
    import verify_send as proof


class FrameSend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        cls.results = json.loads((HERE / "records.json").read_text())
        cls.src = bytes.fromhex((HERE / "rebuilt.hex").read_text())

    def test_exact_fdes_and_corruptions(self):
        self.assertEqual(self.results["target_sha256"], proof.SHA256)
        for r, pc in zip(self.results["records"], proof.DESTS, strict=True):
            self.assertEqual(self.im.exact_fde(pc), (r["start"], r["end"]))
            target = self.im.read(pc, r["end"]-pc)
            self.assertEqual(target.hex(), r["target"])
            self.assertEqual(proof.sha(target), r["target_body_sha256"])
            at = r["source_offset"]
            src = self.src[at:at+r["source_size"]]
            self.assertEqual(proof.sha(src), r["source_body_sha256"])
            self.assertEqual(proof.compare(src, target, r["relocations"]), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            mask = set()
            for field, edge, dest in zip(r["relocations"], r["bindings"], proof.DESTS[pc], strict=True):
                proof.validate(self.im, pc, target, edge, dest)
                self.assertEqual(field, {key: edge[key] for key in ("kind", "offset", "addend")})
                off = field["offset"]
                mask.update(range(off, off+4))
                bad = bytearray(target)
                bad[off] ^= 1
                with self.assertRaisesRegex(ValueError, "redirect"):
                    proof.validate(self.im, pc, bad, edge, dest)
                if dest in proof.GOT:
                    with self.assertRaisesRegex(ValueError, "slot"):
                        proof.validate(self.im, pc, target, dict(edge, target=edge["target"]+1), dest)
            for i in set(range(len(target))) - mask:
                bad = bytearray(target)
                bad[i] ^= 1
                self.assertFalse(proof.compare(src, bytes(bad), r["relocations"])["relocation_qualified"])

    def test_listener_status_and_wake_slot(self):
        self.assertEqual(proof.caller(self.im), self.results["caller"])
        rec = self.results["records"][0]
        self.assertEqual(self.im.read(rec["lsda"]["address"], 16).hex(), rec["lsda"]["raw"])
        self.assertEqual(self.im.read(self.results["wake"]["call"], 3), b"\xff\x51\x08")
        self.assertEqual(self.im.read(0x2cedec6, 2), b"\xb0\x05")
        self.assertEqual(self.im.read(0x2cedf15, 7).hex(), "f049ff4f1031c0")
        self.assertEqual(self.im.read(0x2cedf1e, 2), b"\xb0\x05")
