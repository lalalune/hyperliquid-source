"""RE-015 (issue 3909): node 115 base::fu cp 0x15028f0 and touch 0x1505a50, partial rebuild (not matched)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-base-fu-cp-touch"
SPEC = importlib.util.spec_from_file_location("re015_base_fu_cp_touch_compare", PACKET / "compare.py")
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


class BaseFuCpTouchTests(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'build.sh', 'compare.py', 'offline.log', 'results.json', 'overlay/fu_cp.rs', 'overlay/shell_run.rs'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_results_recheck_against_target(self):
        compare.check()

    def test_recorded_partial_numbers(self):
        rows = {r["name"]: r for r in json.loads((PACKET / "results.json").read_text())}
        cp, touch = rows["cp"], rows["touch"]
        self.assertEqual((cp["target_len"], cp["rebuilt_len"], cp["target_insns"], cp["rebuilt_insns"],
                          cp["same_mnemonic_positions"]), (648, 647, 149, 149, 149))
        self.assertEqual((touch["target_len"], touch["rebuilt_len"]), (281, 295))
        self.assertFalse(cp["equal_outside_relocations"] or touch["equal_outside_relocations"])

    def test_not_registered(self):
        for path in [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]:
            text = path.read_text()
            self.assertNotIn("RE-015-node115-base-fu-cp-touch", text, path.name)


if __name__ == "__main__":
    unittest.main()
