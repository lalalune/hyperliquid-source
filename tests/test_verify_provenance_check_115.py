"""CI must compare committed provenance records with the captured ELF.

tools/build_provenance.py --check exits non-zero when the committed
research/work-items/RE-002-build-provenance/provenance-*.json records
are stale relative to the authenticated ELF bytes, and its error says
to run ``make provenance``. The Makefile only regenerates the records
(no check target) and the verify workflow never ran --check, so a
change to the ELF manifest or the derivation tool that left the
committed records stale passed CI silently.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VerifyProvenanceCheckTest(unittest.TestCase):
    def test_integrity_job_checks_provenance_records(self):
        workflow = (ROOT / ".github" / "workflows" / "verify.yml").read_text(
            encoding="utf-8")
        self.assertIn(
            "python3 tools/build_provenance.py --check", workflow,
            "verify workflow never runs build_provenance.py --check; "
            "stale committed provenance records pass CI")


if __name__ == "__main__":
    unittest.main()
