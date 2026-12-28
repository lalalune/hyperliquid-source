import contextlib
import io
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-round-14cf1d0"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs node #115")
class VoteThreshold115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.q = runpy.run_path(str(PACKET / "both.py"))

    def test_two_collectors_and_threshold(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.q["replay"]()
        self.assertEqual(output.getvalue(), (PACKET / "both.log").read_text())

    def test_saturating_stake_is_observed_before_decision(self):
        q = self.q
        img = q["G"]["o"].elf.load_image(expected=q["G"]["TARGET"])
        # Invert the first cmovb after adding the contribution at +24.
        site = 0x4351e49
        self.assertEqual(img.blob[img.offset(site)], 0x42)
        for caller in (q["A"], q["B"]):
            with self.subTest(caller=hex(caller)):
                trace = q["Quorum"](img, {site: 0x43})
                case = (0, [[q["MAX"], 1], [0]], [1], [0], 1)
                with self.assertRaisesRegex(ValueError, "weight projection"):
                    trace.trial(caller, case, 0, True, 1)
