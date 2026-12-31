"""Node 115 per-asset mark collection fold 0x24e5d00, its rayon helper, join closure and two StackJob executes: extent-mismatch candidates are recorded honestly."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-mark-collect"
CRATE = ROOT / "src" / "node115-risk-mark-collect"
EXPECTED = ("0/5 complete FDEs relocation-qualified (0 raw-equal), 4059 target bytes, "
            "0 raw-equal bytes, 0 non-relocation differences, 5 unmatched, "
            "0 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0 plus the locked rayon/jemallocator sources already cached (no network)."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class MarkCollect115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_record_is_an_extent_mismatch(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        expected = [(0x24E5D00, 0x24E5F87, 636, 647), (0x29F9D30, 0x29FA058, 565, 808),
                    (0x2951BF0, 0x2952242, 1218, 1618),
                    (0x2A15D80, 0x2A15FAA, 543, 554), (0x2A17750, 0x2A17900, 690, 432)]
        self.assertEqual([(r["start"], r["end"], r["built_bytes"], r["target_fde_bytes"]) for r in doc["records"]],
                         expected)
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        windows = load_registry(ROOT)["windows"]
        for rec in doc["records"]:
            self.assertEqual(rec["status"], "unmatched-extent")
            self.assertIsNone(rec["relocations"])
            if rec["start"] in (0x2A15D80, 0x2A17750):
                continue  # These two were replaced under other IDs. See the next test.
            window, = [w for w in windows if w["id"] == rec["id"]]
            while window["evidence"] != str((PACKET / "records.json").relative_to(ROOT)):
                previous = window["prior_candidate"]
                for key in ("id", "target", "start", "end", "target_body_sha256"):
                    self.assertEqual(previous[key], window[key])
                window = previous
            self.assertEqual(window["comparison_mode"], "extent-mismatch")
            self.assertEqual(window["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(window["source"]["length"], rec["built_bytes"])
            self.assertEqual(window["target_body_sha256"], rec["target_body_sha256"])

    def test_stack_jobs_are_registered_as_rayon_core(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        at = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        for start, end in ((0x2A15D80, 0x2A15FAA), (0x2A17750, 0x2A17900)):
            window = at[start]
            self.assertEqual((window["end"], window.get("dependency")), (end, "vendored-crates"))
            self.assertNotEqual(window.get("comparison_mode"), "extent-mismatch")

    def test_corrupted_body_is_rejected(self):
        bodies = PACKET / "bodies.bin"
        original = bodies.read_bytes()
        try:
            bodies.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertNotEqual(run().returncode, 0)
        finally:
            bodies.write_bytes(original)

    def test_manifest_matches_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-mark-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['research/work-items/RE-007-node115-risk-mark-collect/README.md', 'research/work-items/RE-007-node115-risk-mark-collect/bodies.bin', 'research/work-items/RE-007-node115-risk-mark-collect/boundary.py', 'research/work-items/RE-007-node115-risk-mark-collect/calls.py', 'research/work-items/RE-007-node115-risk-mark-collect/offline.log', 'research/work-items/RE-007-node115-risk-mark-collect/packet.json', 'research/work-items/RE-007-node115-risk-mark-collect/records.json', 'research/work-items/RE-007-node115-risk-mark-collect/register.py', 'research/work-items/RE-007-node115-risk-mark-collect/shape.py', 'research/work-items/RE-007-node115-risk-mark-collect/verify.py', 'src/node115-risk-mark-collect/Cargo.lock', 'src/node115-risk-mark-collect/Cargo.toml', 'src/node115-risk-mark-collect/px/Cargo.toml', 'src/node115-risk-mark-collect/px/src/lib.rs', 'src/node115-risk-mark-collect/src/main.rs', 'tests/test_risk_mark_collect_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 10)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
