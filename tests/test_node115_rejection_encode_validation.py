"""RE-012-node115-rejection-encode-validation: re-derive the #115 rejection encoder checks of db8a8607b9."""

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-rejection-encode-validation"


def rows(name):
    return [line.split("\t") for line in (PACKET / name).read_text(encoding="utf-8").splitlines()]


class RejectionEncodeValidation(unittest.TestCase):
    def test_verify_reproduces_retained_tables(self):
        done = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(done.stdout.rstrip().endswith("PASS"), done.stdout)

    def test_comparison_claims(self):
        metric = {r[1]: r[2] for r in rows("comparison.tsv") if r[0] == "metric"}
        self.assertEqual((metric["raw_equal"], metric["bytes"]), ("325", "383"))
        self.assertEqual((metric["non_relocation_equal"], metric["non_relocation_bytes"]), ("311", "311"))
        self.assertEqual(metric["differing_outside_fields"], "-")
        fields = [r for r in rows("comparison.tsv") if r[0] == "field"]
        self.assertEqual(len(fields), 18)
        self.assertEqual(len([r for r in rows("comparison.tsv") if r[0] == "target"]), 13)

    def test_vectors_release_and_move(self):
        table = rows("vectors.tsv")
        header, body = table[0], table[1:]
        col = {name: i for i, name in enumerate(header)}
        for r in body:
            if r[col["tag"]] == "8":
                self.assertEqual(r[col["out_ptr"]], "payload+0", r)
                self.assertNotIn("sdallocx", r[col["events"]], r)
            else:
                self.assertEqual((r[col["out_cap"]], r[col["out_ptr"]], r[col["out_len"]]), ("0", "0x1", "0"), r)
            self.assertTrue(r[col["events"]].startswith("now,encode_in_place(mode %s),now,sub_timespec"
                                                       % r[col["mode"]]), r)

    def test_controls_bite(self):
        for r in rows("controls.tsv"):
            self.assertTrue(r[-1].startswith(("rejected", "changed", "raw ")), r)
        log = rows("rust-controls.log")
        self.assertEqual(log[0][:2], ["baseline", "pass"])
        self.assertEqual([r[1] for r in log[1:]], ["killed"] * 4)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if line.strip()}, {'README.md', 'verify.py', 'comparison.tsv', 'facts.tsv', 'vectors.tsv', 'controls.tsv', 'rust_controls.py', 'rust-controls.log', 'port-collision.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
