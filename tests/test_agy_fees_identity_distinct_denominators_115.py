"""Regression: fees identity data/dep denominators must be distinct and in scope."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-agy-fees-identity-closure"
spec = importlib.util.spec_from_file_location("fees_identity_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def write_refs(pkt, rows):
    lines = ["va\tsection\tfn\tdisp\tnext\tmode\tgslot"]
    lines += ["\t".join(r) for r in rows]
    (pkt / "data_refs.tsv").write_text("\n".join(lines) + "\n")


class FeesDistinctDenominatorsTests(unittest.TestCase):
    def rows(self):
        rows = []
        for sec, n in ((".rodata", 769), (".data.rel.ro", 241), (".data", 8)):
            for _ in range(n):
                i = len(rows)
                rows.append([hex(0x100000 + i * 8), sec, "0x2000", "0x2004", "0x2008", "direct", "0x0"])
        return rows

    def test_distinct_refs_pass_and_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            pkt = Path(td)
            write_refs(pkt, self.rows())
            self.assertEqual(len(verify.load_data_refs(pkt)), 1018)
            dup = self.rows()
            dup[-1][0] = dup[0][0]  # same row count, one distinct ref lost
            write_refs(pkt, dup)
            with self.assertRaises(ValueError):
                verify.load_data_refs(pkt)

    def test_duplicate_dep_va_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            pkt = Path(td)
            (pkt / "dep_unwind_vas.txt").write_text("\n".join(hex(0x3000 + i * 16) for i in range(84)) + "\n")
            self.assertEqual(len(verify.load_dep_unwind_vas(pkt)), 84)
            lines = [hex(0x3000 + i * 16) for i in range(84)]
            lines[-1] = lines[0]
            (pkt / "dep_unwind_vas.txt").write_text("\n".join(lines) + "\n")
            with self.assertRaises(ValueError):
                verify.load_dep_unwind_vas(pkt)


if __name__ == "__main__":
    unittest.main()
