"""Static controls for the four #115 IP permit tree promotion windows."""
from pathlib import Path
import hashlib
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-a-promotion"
sys.path.insert(0, str(HERE))
import verify_promotion as proof
from byte_progress import compare
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows


class Promotion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        cls.proof = json.loads((HERE / "records.json").read_text())
        cls.raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())

    def test_exact_fdes_and_unwind(self):
        self.assertEqual(self.proof["target_sha256"], proof.SHA256)
        self.assertEqual([r["start"] for r in self.proof["records"]], list(proof.EDGES))
        for rec in self.proof["records"]:
            pc = rec["start"]
            self.assertEqual(self.im.exact_fde(pc), (pc, rec["end"]))
            n = rec["end"] - pc
            target = self.im.read(pc, n)
            self.assertEqual(target.hex(), rec["target"])
            start = rec["source_offset"]
            src = self.raw[start:start+n]
            self.assertEqual(compare(src, target, rec["relocations"]), rec["comparison"])
            self.assertTrue(rec["comparison"]["relocation_qualified"])
            lsda = rec["lsda"]
            if pc == proof.PENDING:
                self.assertIsNone(lsda["address"])
            else:
                data = bytes.fromhex(lsda["raw"])
                self.assertEqual(data, self.im.read(lsda["address"], len(data)))
            masked = {i for f in rec["relocations"] for i in range(f["offset"], f["offset"]+4)}
            for i in set(range(n)) - masked:
                bad = bytearray(target)
                bad[i] ^= 1
                self.assertFalse(compare(src, bytes(bad), rec["relocations"])["relocation_qualified"])
        control = self.proof["control"]
        self.assertEqual(control["source_size"], 419)
        self.assertIsNone(control["comparison"])

    def test_operand_corruption_and_data(self):
        for rec in self.proof["records"]:
            pc = rec["start"]
            code = bytes.fromhex(rec["target"])
            for rel, binding, dest in zip(rec["relocations"], rec["bindings"],
                                          proof.EDGES[pc], strict=True):
                field = (rel["offset"], rel["kind"], rel["addend"], (binding["symbol"],))
                checked = proof.check_operand(self.im, code, pc, field, dest)
                self.assertEqual(checked.items() - binding.items(), set())
                bad = bytearray(code)
                bad[field[0]] ^= 1
                with self.assertRaisesRegex(ValueError, "redirected"):
                    proof.check_operand(self.im, bad, pc, field, dest)
                if dest in proof.DIRECT or dest in proof.GOT:
                    with self.assertRaises(ValueError):
                        proof.check_operand(self.im, code, pc, (*field[:3], ("wrong",)), dest)
                if dest in proof.GOT:
                    with patch.dict(self.im.relative(), {dest: binding["resolved"]+1}):
                        with self.assertRaisesRegex(ValueError, "GOT"):
                            proof.check_operand(self.im, code, pc, field, dest)
                if dest in proof.LITERALS:
                    literal = proof.LITERALS[dest]
                    self.assertEqual(binding["text"].encode(), self.im.read(dest, len(literal)))
                    obj = SimpleNamespace(data={"text": literal[:-1] + b"!"})
                    units = SimpleNamespace(data=lambda *_: (obj, "text", 0))
                    with self.assertRaisesRegex(ValueError, "data differs"):
                        proof.data_reference(self.im, units, None, None, dest)
                if dest in proof.LOCATIONS:
                    file = binding["file"].encode()
                    self.assertEqual(file, self.im.read(self.im.relative()[dest], len(file)))
                    self.assertEqual(self.im.location(dest, self.im.relative())[1:], proof.LOCATIONS[dest])

    def test_registered_placements_preserve_the_original_shard(self):
        path = "research/byte-windows/transport-a-promotion.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertIn(path, registry["shards"])
        shard = json.loads((ROOT / path).read_bytes())
        chain = ReplacedRows(ROOT, registry)
        source = (HERE / "rebuilt.hex").relative_to(ROOT).as_posix()
        originals = []
        for current, record in zip(shard["windows"], self.proof["records"], strict=True):
            self.assertEqual(current["start"], record["start"])
            self.assertEqual(current["end"], record["end"])
            self.assertEqual(current["target_body_sha256"], record["target_body_sha256"])
            original = chain.pinned(current, lambda row: row["source"]["path"] == source)
            self.assertEqual(original["source"]["body_sha256"], record["source_body_sha256"])
            originals.append(original)

        # Keep the original packet's digest as a check on the full pre-placement rows.
        previous = json.dumps({**shard, "windows": originals}, indent=2) + "\n"
        self.assertEqual(hashlib.sha256(previous.encode()).hexdigest(),
                         "90847d08d198f1565e2549341e158bdc62f8b0c708af29123d0ec128c456146b")
