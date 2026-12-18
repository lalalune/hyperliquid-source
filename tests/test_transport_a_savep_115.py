"""Static replay and negative controls for #115 savep, RE-012 / #3911."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-a-savep"
with patch.object(sys, "path", [str(HERE), *sys.path]), patch.dict(sys.modules):
    for name in ("proof", "verify", "replay"):
        sys.modules.pop(name, None)
    import verify_savep as proof


class ConfigWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        cls.results = json.loads((HERE / "records.json").read_text())
        cls.records = cls.results["records"]
        cls.src = bytes.fromhex((HERE / "rebuilt.hex").read_text())

    def test_writer_and_complete_functions(self):
        proof.check_writer(self.im)
        self.assertEqual(self.results["target_sha256"], proof.SHA256)
        self.assertEqual([r["start"] for r in self.records], list(proof.EDGES))
        parent = self.results["unmatched_writer"]
        self.assertIsNone(parent["comparison"])
        for r in [*self.records, parent]:
            pc, end, pos = r["start"], r["end"], r["source_offset"]
            self.assertEqual(self.im.exact_fde(pc), (pc, end))
            code = self.im.read(pc, end - pc)
            self.assertEqual(code.hex(), r["target"])
            self.assertEqual(proof.sha(code), r["target_body_sha256"])
            src = self.src[pos:pos + r["source_size"]]
            self.assertEqual(proof.sha(src), r["source_body_sha256"])
            if r is parent:
                self.assertNotEqual(len(src), len(code))
                continue
            self.assertEqual(proof.compare(src, code, r["relocations"]), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            lsda = r["lsda"]
            if lsda["address"]:
                raw = bytes.fromhex(lsda["raw"])
                self.assertEqual(self.im.read(lsda["address"], len(raw)), raw)
            masked = set()
            for field, edge, dest in zip(r["relocations"], r["bindings"], proof.EDGES[pc], strict=True):
                proof.check_edge(self.im, pc, code, edge, dest)
                self.assertEqual(field, {k: edge[k] for k in ("kind", "addend", "offset")})
                off = field["offset"]
                masked.update(range(off, off+4))
                changed = bytearray(code)
                changed[off] ^= 1
                with self.assertRaisesRegex(ValueError, "redirect"):
                    proof.check_edge(self.im, pc, changed, edge, dest)
            for i in set(range(len(src))) - masked:
                changed = bytearray(code)
                changed[i] ^= 1
                self.assertFalse(proof.compare(src, bytes(changed), r["relocations"])["relocation_qualified"])

    def test_wrong_template_and_json_formatter(self):
        rmp, _, json_error = self.records[:3]
        code = bytes.fromhex(rmp["target"])
        literal = dict(rmp["bindings"][2], literal=proof.TEMPLATE.replace(b"savep", b"saveX").hex())
        with self.assertRaisesRegex(ValueError, "diagnostic template"):
            proof.check_edge(self.im, proof.RMP, code, literal, proof.TEXT)
        edge = rmp["bindings"][1]
        for key in ("symbol", "target"):
            wrong = {**edge, key: json_error["bindings"][1][key]}
            with self.assertRaisesRegex(ValueError, "GOT"):
                proof.check_edge(self.im, proof.RMP, code, wrong, edge["destination"])
