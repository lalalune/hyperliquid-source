"""RE-008-node115-advance-round-emulation: re-derive the #115 round advancement vectors and controls."""

import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-advance-round-emulation"


def load():
    spec = importlib.util.spec_from_file_location("re008_advance_round_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


class AdvanceRoundEmulation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load()
        cls.texts = cls.verify.derive(cls.verify.x.load_image())

    def test_retained_tables_reproduce(self):
        for name, text in self.texts.items():
            self.assertEqual((PACKET / name).read_text(encoding="utf-8"), text, name)

    def test_vector_counts_and_controls(self):
        lines = self.texts["advance.tsv"].splitlines()
        al = lines[0].split("\t").index("al")
        rows = [line.split("\t") for line in lines[1:]]
        self.assertEqual(len(rows), 50)
        self.assertEqual(sum(row[al] == "0" for row in rows), 5)
        controls = [line.split("\t") for line in self.texts["controls.tsv"].splitlines()[1:]]
        self.assertEqual(len(controls), 12)
        self.assertTrue(all(int(row[5]) > 0 for row in controls))

    def test_local_decoding_is_limited_to_two_forms(self):
        sites = [line.split("\t") for line in self.texts["facts.tsv"].splitlines() if line.startswith("local_decode")]
        self.assertEqual([row[1] for row in sites],
                         ["0x15eda7e", "0x2e19b5c", "0x2e19b9e", "0x2e19bc4", "0x2e19c0f", "0x2e19c2c"])
        self.assertEqual({row[3] for row in sites}, {"shld/8", "cmpxchg/1"})
        v = self.verify
        with self.assertRaises(v.x.EvidenceError):
            v.decode_local_forms(lambda at, n: bytes([0x0F, 0x05] + [0] * 14)[:n], 0)   # syscall stays refused
        with self.assertRaises(v.x.EvidenceError):
            v.decode_local_forms(lambda at, n: bytes([0x0F, 0xB0, 0x4D, 0x10] + [0] * 12)[:n], 0)  # no lock

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-advance-round-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'advance.tsv', 'controls.tsv', 'facts.tsv', 'rust-controls.log', 'rust_controls.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
