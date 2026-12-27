import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-008-i3926-consensus-peer-relocations"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress  # noqa: E402


class TestConsensusPeerRelocations115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-consensus-peer-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 6)
        for line in lines:
            expected, fname = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {fname}")

    def _registry_path(self, registry: dict) -> Path:
        # The packet comparator expects a single JSON file with all windows inline.
        (REPO / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=REPO / "work", delete=False) as tmp:
            path = Path(tmp.name)
            self.addCleanup(path.unlink, missing_ok=True)
            json.dump(registry, tmp)
        return path

    def test_rebuild_self_test(self) -> None:
        registry = self._registry_path(byte_progress.load_registry(REPO))
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--self-test", "--registry", str(registry)],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("PASS: 116 consensus windows upgraded", proc.stdout)
        self.assertIn("18 newly 100% raw-equal", proc.stdout)
        self.assertIn("1229 relocations placed", proc.stdout)
        self.assertIn("+4636 raw-equal B", proc.stdout)

    def test_staged_byte_coverage_and_post_merge_idempotency(self) -> None:
        comp = json.loads((PACKET / "comparison.json").read_text())
        placed_sha = hashlib.sha256((PACKET / "placed.bin").read_bytes()).hexdigest()
        comp_sha = hashlib.sha256((PACKET / "comparison.json").read_bytes()).hexdigest()

        reg = byte_progress.load_registry(REPO)
        components = json.loads((REPO / "research/components.json").read_text())["components"]

        # Build staged delta directly from committed comparison.json & current registry
        import runpy

        mod = runpy.run_path(str(PACKET / "rebuild.py"))
        _, _, rebuilt_comp, previous = mod["run_reconstruction"](self._registry_path(reg))
        self.assertEqual(rebuilt_comp, comp)
        delta = mod["build_delta"](comp["records"], previous, placed_sha, comp_sha)

        reg["evidence_sha256"].update(delta["evidence_sha256"])
        # Placed by address: a later packet may have replaced one of these rows under another id.
        places = {w["start"]: i for i, w in enumerate(reg["windows"]) if w["target"] == "node115"}
        for w in delta["windows"]:
            self.assertIn(w["start"], places)
            reg["windows"][places[w["start"]]] = w

        staged = REPO / "work/i3926/_tmp_test_b3_staged.json"
        staged.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Coverage over the windows of this packet only: any other consensus window, for example
            # the partial same-extent candidate 0x2e32e60, is not a claim of this packet.
            staged.write_text(json.dumps(dict(reg, windows=delta["windows"])))
            cov = byte_progress.load_coverage(REPO, staged.relative_to(REPO).as_posix(), components)
            staged.write_text(json.dumps(reg))
            cons = cov["components"]["consensus"]
            self.assertEqual((cons["windows"], cons["relocation_qualified_windows"], cons["raw_equal_windows"]),
                             (116, 116, 18))
            self.assertEqual(cons["equal_non_relocation_bytes"], cons["non_relocation_bytes"])
            # Post-merge idempotency: running reconstruction on the already-upgraded registry matches byte-for-byte
            p2, r2, c2, _ = mod["run_reconstruction"](staged)
            self.assertEqual(p2, (PACKET / "placed.bin").read_bytes())
            self.assertEqual(r2, (PACKET / "rejected.bin").read_bytes())
            self.assertEqual(c2, comp)
        finally:
            staged.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
