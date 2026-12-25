"""Node 115 leverage update: validate the promoted whole-FDE comparison."""
import copy
import json
import runpy
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-leverage-update"
EXPECTED = ("0x44831a0..0x44834f3: relocation-qualified 851/851 B "
            "(13 relocs = 52 B, 799/799 non-reloc equal, 0 diffs, 3/3 negative controls rejected)")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo") or not shutil.which("readelf") or not shutil.which("objdump"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class LeverageUpdate115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "cargo/rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuilt twice identical", proc.stdout)

    def test_window_is_relocation_qualified_not_raw_equal(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec, = doc["records"]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x44831A0, 0x44834F3, 851))
        self.assertEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertEqual(rec["status"], "relocation-qualified")
        self.assertTrue(rec["relocation_qualified"])
        self.assertLess(rec["raw_equal_bytes"], rec["target_fde_bytes"])
        self.assertEqual(len(rec["relocations"]), 13)
        self.assertEqual(rec["relocation_bytes"], 52)
        self.assertEqual((rec["non_relocation_bytes"], rec["equal_non_relocation_bytes"]), (799, 799))
        self.assertEqual(rec["negative_controls"], {"free_byte_flip_offset": 0, "controls_rejected": 3})
        self.assertEqual([c["dest"] for c in rec["target_calls"] if "slot" not in c],
                         ["0x4717860", "0x47172c0", "0x3ed2d10"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        window, = ours
        window = packet_row(self, window, PACKET.name)
        self.assertNotEqual(window.get("comparison_mode"), "extent-mismatch")
        self.assertEqual((window["start"], window["end"]), (rec["start"], rec["end"]))
        self.assertEqual(window["target_body_sha256"], rec["target_body_sha256"])
        self.assertEqual(window["source"], {
            "path": str((PACKET / "bodies.bin").relative_to(ROOT)), "encoding": "binary",
            "offset": 0, "length": 851, "body_sha256": rec["source_body_sha256"],
        })
        self.assertEqual(window["relocations"], {
            "path": str((PACKET / "records.json").relative_to(ROOT)),
            "pointer": ["records", 0, "relocations"],
        })

    def test_rebuild_normalizes_only_function_disambiguator(self):
        verify = runpy.run_path(str(PACKET / "verify.py"))
        check = verify["check_rebuilt"]
        doc = json.loads((PACKET / "records.json").read_text())
        code = (PACKET / "bodies.bin").read_bytes()
        replay = copy.deepcopy(doc)
        replay["records"][0]["symbol"] = "_ZN18leverage_update_l115update_leverage17hfa25ff4de37c56e8E"
        check(code, replay)
        self.assertNotEqual(replay["records"][0]["symbol"], doc["records"][0]["symbol"])
        with self.assertRaisesRegex(ValueError, "bodies.bin drift"):
            check(bytes([code[0] ^ 1]) + code[1:], replay)
        for field, value in (
            ("symbol", "_ZN18leverage_update_l115wrong_function17hfa25ff4de37c56e8E"),
            ("built_bytes", 1125),
            ("target_body_sha256", "0" * 64),
            ("relocations", []),
            ("negative_controls", {"free_byte_flip_offset": 0, "controls_rejected": 0}),
        ):
            with self.subTest(field=field):
                corrupt = copy.deepcopy(replay)
                corrupt["records"][0][field] = value
                with self.assertRaises(ValueError):
                    check(code, corrupt)
        corrupt = copy.deepcopy(replay)
        corrupt["records"][0]["relocations"][4]["symbol"] += "changed"
        with self.assertRaisesRegex(ValueError, "records.json drift"):
            check(code, corrupt)


if __name__ == "__main__":
    unittest.main()
