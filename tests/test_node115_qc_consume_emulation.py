"""RE-008-node115-qc-consume-emulation: re-derive the #115 QC consumer vectors and controls."""

import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-qc-consume-emulation"


def load():
    spec = importlib.util.spec_from_file_location("re008_qc_consume_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


class QcConsumeEmulation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load()
        cls.texts = cls.verify.derive(cls.verify.x.load_image())

    def test_retained_tables_reproduce(self):
        for name, text in self.texts.items():
            self.assertEqual((PACKET / name).read_text(encoding="utf-8"), text, name)

    def test_vector_counts_and_controls(self):
        record = [line.split("\t") for line in self.texts["record.tsv"].splitlines()[1:]]
        outcomes = sorted(row[5] for row in record)
        self.assertEqual((outcomes.count("equal"), outcomes.count("conflict"), outcomes.count("miss")),
                         (10, 10, 15))
        process = [line.split("\t") for line in self.texts["process.tsv"].splitlines()[1:]]
        self.assertEqual(len(process), 15)
        for row in process:
            self.assertEqual(row[10].count("advance:"), 1, row[0])
        controls = [line.split("\t") for line in self.texts["controls.tsv"].splitlines()[1:]]
        self.assertEqual(len(controls), 10)
        self.assertTrue(all(int(row[5]) > 0 for row in controls))

    def test_classifier_rejects_wrong_effects(self):
        v = self.verify
        key, value = 7, bytes(range(32))
        good = ("upsert", 0xA0, key, value.hex(), v.LOC_MISS)
        self.assertEqual(v.classify_record([good], key, value), ("miss", "-"))
        for bad in (("upsert", 0xA8, key, value.hex(), v.LOC_MISS),
                    ("upsert", 0xA0, key + 1, value.hex(), v.LOC_MISS),
                    ("upsert", 0xA0, key, value[::-1].hex(), v.LOC_MISS),
                    ("upsert", 0xA0, key, value.hex(), v.LOC_CONFLICT),
                    ("log", key + 1, value.hex(), "00" * 32, "")):
            with self.assertRaises(v.Mismatch, msg=str(bad)):
                v.classify_record([bad], key, value)
        with self.assertRaises(v.Mismatch):
            v.classify_record([good, good], key, value)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-qc-consume-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'controls.tsv', 'facts.tsv', 'process.tsv', 'record.tsv', 'rust-controls.log', 'rust_controls.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
