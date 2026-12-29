"""Node 115 UserState::available_margin 0x3beb700 (offset-aligned partial) and folds 0x3beb980, 0x3beb390, 0x3bebd70 (extent mismatches)."""
import hashlib
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-available-margin"
EXPECTED = ("0x3beb700..0x3beb972: 626 B, 569 raw equal, 568/570 non-relocation bytes equal "
            "(differing offsets [45, 294]), relocation_qualified=False, 14 relocation fields resolved")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def superseded(window, packet="RE-007-node115-margin-folds"):
    """A later packet now backs the window, as a full match."""
    window, = packet_rows(ROOT, [window], packet)
    return "comparison_mode" not in window


def can_rebuild():
    if not shutil.which("rustc") or not shutil.which("readelf"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "-vV"], capture_output=True, text=True, check=False)
    return (probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")
            and "host: x86_64-unknown-linux-gnu" in probe.stdout.splitlines())


class AvailableMargin115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "requires Linux x86-64 rustc 1.95.0 and readelf")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Pre-#12995 and archived builds agree on 4936 bytes.", proc.stdout)
        self.assertIn("Current build verified separately (4938 bytes).", proc.stdout)
        self.assertIn(EXPECTED + ", rebuilt twice identical", proc.stdout)

    def test_record_is_partial_not_credited(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        rec = doc["records"][0]
        self.assertEqual((rec["start"], rec["end"], rec["built_bytes"]), (0x3BEB700, 0x3BEB972, 626))
        self.assertFalse(rec["relocation_qualified"])
        self.assertEqual(rec["non_relocation_difference_offsets"], [45, 294])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertTrue(superseded(ours[0]))

    def test_fold_is_extent_mismatch_here_and_superseded(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec = doc["records"][1]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x3BEB980, 0x3BEBD62, 994))
        self.assertNotEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertIsNone(rec["relocations"])
        self.assertEqual(rec["target_btree_next_calls"], ["0x3bebb05"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertTrue(superseded(ours[0]))
        proc = run()
        self.assertIn("0x3beb980..0x3bebd62: extent mismatch, target FDE 994 B, built cross_summary 1479 B", proc.stdout)

    def test_deficit_list_is_extent_mismatch_here_and_superseded(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec = doc["records"][2]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x3BEB390, 0x3BEB700, 880))
        self.assertNotEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertIsNone(rec["relocations"])
        self.assertEqual(rec["target_btree_next_calls"], ["0x3beb615"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertTrue(superseded(ours[0]))
        self.assertIn("0x3beb390..0x3beb700: extent mismatch, target FDE 880 B, built margin_deficits 1384 B",
                      run().stdout)

    def test_shortfall_is_extent_mismatch_here_and_superseded(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec = doc["records"][3]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x3BEBD70, 0x3BEC0F2, 898))
        self.assertNotEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertIsNone(rec["relocations"])
        self.assertEqual(rec["target_btree_next_calls"], ["0x3bebed5"])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertTrue(superseded(ours[0], "RE-007-i3916-risk-initial-shortfall"))
        self.assertIn("0x3bebd70..0x3bec0f2: extent mismatch, target FDE 898 B, built initial_shortfall 1447 B",
                      run().stdout)

    def test_archived_and_current_source_pins(self):
        verify = runpy.run_path(str(PACKET / "verify.py"))
        recover = verify["packet_sources"]
        pins = json.loads((PACKET / "records.json").read_bytes())["sources"]
        self.assertEqual({p: hashlib.sha256(b).hexdigest() for p, b in recover().items()}, pins)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in [*pins, verify["OWNED"]]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes((ROOT / name).read_bytes())
            for name in [*pins, verify["OWNED"]]:
                # Authenticate even those lines that are absent from the archived build.
                data = (root / name).read_bytes()
                spans = verify["INSERTIONS"].get(name, (None, [(1, 1)]))[1]
                if name == verify["AM"]:
                    spans = [(110, 110), (179, 179)]
                for start, _ in spans:
                    with self.subTest(name=name, start=start):
                        lines = data.splitlines(keepends=True)
                        lines[start - 1] = b" " + lines[start - 1]
                        (root / name).write_bytes(b"".join(lines))
                        with self.assertRaisesRegex(ValueError, "source digest " + name):
                            recover(root)
                        (root / name).write_bytes(data)

    def test_corrupted_body_is_rejected(self):
        # Keep the committed evidence immutable, even during a parallel manifest check.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("artifacts", "tools", "src"):
                (root / name).symlink_to(ROOT / name, target_is_directory=True)
            copy = shutil.copytree(PACKET, root / PACKET.relative_to(ROOT))
            bodies = copy / "bodies.bin"
            original = bodies.read_bytes()
            bodies.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            proc = subprocess.run([sys.executable, str(copy / "verify.py")], cwd=root,
                                  capture_output=True, text=True, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ValueError: digests", proc.stderr)

    def test_manifest_matches_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-available-margin/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-available-margin/README.md', 'research/work-items/RE-007-node115-risk-available-margin/bodies.bin', 'research/work-items/RE-007-node115-risk-available-margin/experiments.py', 'research/work-items/RE-007-node115-risk-available-margin/inputs/f6f6a1b634f886-am.rs.txt', 'research/work-items/RE-007-node115-risk-available-margin/offline.log', 'research/work-items/RE-007-node115-risk-available-margin/records.json', 'research/work-items/RE-007-node115-risk-available-margin/register.py', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/README.md', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/current.diff', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/mode-change.diff', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/mode-change.log', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/offline.log', 'research/work-items/RE-007-node115-risk-available-margin/verify.py', 'src/node115-risk-available-margin/Cargo.toml', 'src/node115-risk-available-margin/src/lib.rs', 'tests/test_risk_available_margin_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
