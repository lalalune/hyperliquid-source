"""Recompile the #115 visitor diagnostics and replay PC32 and vtable checks."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-alt-chain-diagnostics"
REPLAY = runpy.run_path(str(PACKET / "replay.py"))


class ChainDiagnostics(unittest.TestCase):
    def test_exact_rebuild(self):
        REPLAY["replay"](False)
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(len(report["records"]), 289)
        self.assertEqual(sum(r["gain"] for r in report["stats"].values()), 1154)
        self.assertEqual(sum(len(r["vtables"]) for r in report["records"]), 481)
        self.assertEqual(sum(len(r["alternatives"]) for r in report["records"]), 54)

    def test_singular_plural_boundaries(self):
        singular = b"struct CValidatorStake"
        plural = singular + b"s"
        data = singular + b"struct ValidatorHardPolicy" + plural + b"struct CValidatorProfile"
        positions = REPLAY["positions"]
        self.assertEqual(positions(data, 0, singular.decode()), [0])
        self.assertEqual(positions(data, 0, plural.decode()), [data.rindex(plural)])
        self.assertEqual(positions(plural + b" with 3 elements", 0, plural.decode()), [])
