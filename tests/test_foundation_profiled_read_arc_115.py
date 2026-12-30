"""RE-012 #3927: deterministic replay and negative controls for the unregistered Arc-read candidate."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-profiled-read-arc-4fc1660"
SPEC = importlib.util.spec_from_file_location("profiled_read_arc_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
try:
    import capstone
except ImportError:
    capstone = None


@unittest.skipUnless(capstone and v.NODE.exists(), "capstone or node #115 unavailable")
class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.BASE.Elf(v.NODE)
        cls.envelope = json.loads((HERE / "records.json").read_text())
        cls.record = cls.envelope["record"]
        cls.candidate = (HERE / "candidate.bin").read_bytes()
        cls.target = cls.node.read(v.START, v.END - v.START)
        cls.rows = [{k: row[k] for k in ("offset", "width", "kind", "addend")}
                    for row in cls.record["relocations"]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-profiled-read-arc-4fc1660/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'candidate.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/dep/Cargo.toml', 'crate/dep/src/lib.rs', 'crate/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        listed = set()
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split("  ", 1)
            listed.add(path)
            self.assertEqual(hashlib.sha256((HERE / path).read_bytes()).hexdigest(), digest, path)
        expected = {str(p.relative_to(HERE)) for p in HERE.rglob("*")
                    if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts}
        self.assertEqual(listed, expected)

    def test_committed_record_replay(self):
        self.assertEqual(self.envelope["node_sha256"], v.SHA256)
        self.assertEqual(self.record["candidate_sha256"], hashlib.sha256(self.candidate).hexdigest())
        self.assertFalse(self.record["relocation_qualified"])
        v.check(self.record, self.candidate, self.node)

    def test_residual_recomputation(self):
        self.assertEqual(v.instruction_diff(self.candidate, self.target), self.record["residual"])
        self.assertEqual(len(self.record["residual"]["hunks"]), 47)
        self.assertEqual(len(v.external_operands(self.target, v.START)), 47)
        self.assertEqual(len(self.rows), 48)

    def test_relocation_mask_synthetic_controls(self):
        left = bytearray(b"aaaaXXXXccccWWWW")
        right = bytearray(b"aaaaYYYYccccZZZZ")
        rows = [dict(offset=4, width=4), dict(offset=12, width=4)]
        self.assertTrue(v.masked_equal(left, right, rows))
        right[0] ^= 1
        self.assertFalse(v.masked_equal(left, right, rows))
        self.assertFalse(v.masked_equal(left, right, [dict(offset=-1, width=4)]))
        self.assertFalse(v.masked_equal(left, right, [dict(offset=len(left) - 3, width=4)]))

    def test_length_controls(self):
        self.assertFalse(v.masked_equal(self.candidate, self.target + b"\0", self.rows))
        self.assertFalse(v.masked_equal(self.candidate[:-1], self.target[:-1], self.rows))
        self.assertFalse(v.masked_equal(self.candidate + b"\0", self.target, self.rows))

    def test_mutated_candidate_digest_is_rejected(self):
        bad = bytearray(self.candidate)
        bad[0] ^= 1
        self.assertNotEqual(hashlib.sha256(bad).hexdigest(), self.record["candidate_sha256"])
        with self.assertRaisesRegex(SystemExit, "candidate digest"):
            v.check(self.record, bytes(bad), self.node)

    def test_unmasked_residual_is_rejected(self):
        bad = bytearray(self.target)
        for i in range(len(bad)):
            if all(not row["offset"] <= i < row["offset"] + row["width"] for row in self.rows):
                bad[i] ^= 1
                break
        else:
            self.fail("target has no unmasked byte")
        self.assertNotEqual(v.sha(bad), self.record["target_sha256"])
        self.assertFalse(v.masked_equal(self.candidate, bad, self.rows))

    @unittest.skipUnless(os.environ.get("HL_REBUILD"), "set HL_REBUILD=1 to rebuild the crate with cargo")
    def test_rebuild(self):
        out = HERE.parents[2] / "work/i3927-unittest-rebuild"
        record, candidate = v.compare(v.build(out), self.node)
        self.assertEqual(record, self.record)
        self.assertEqual(candidate, self.candidate)


if __name__ == "__main__":
    unittest.main()
