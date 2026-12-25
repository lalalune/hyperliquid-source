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
        by_id = {w["id"]: i for i, w in enumerate(reg["windows"])}
        for w in delta["windows"]:
            self.assertIn(w["id"], by_id)
            reg["windows"][by_id[w["id"]]] = w

        staged = REPO / "work/i3926/_tmp_test_b3_staged.json"
        staged.parent.mkdir(parents=True, exist_ok=True)
        try:
            staged.write_text(json.dumps(reg))
            cov = byte_progress.load_coverage(REPO, staged.relative_to(REPO).as_posix(), components)
            cons = cov["components"]["consensus"]
            self.assertGreaterEqual(cons["raw_equal_windows"], 18)
            cons_partials = [
                w for w in cov["windows"]
                if w["component"] == "consensus" and not w["relocation_qualified"]
            ]
            self.assertLessEqual(
                {w["id"] for w in cons_partials},
                {"node115-re008-block-clone-2e32e60"},
            )
            partial_diffs = sum(len(w["non_relocation_difference_offsets"]) for w in cons_partials)
            self.assertEqual(
                cons["equal_non_relocation_bytes"],
                cons["non_relocation_bytes"] - partial_diffs,
            )
            # Post-merge idempotency: running reconstruction on the already-upgraded registry matches byte-for-byte
            p2, r2, c2, _ = mod["run_reconstruction"](staged)
            self.assertEqual(p2, (PACKET / "placed.bin").read_bytes())
            self.assertEqual(r2, (PACKET / "rejected.bin").read_bytes())
            self.assertEqual(c2, comp)
        finally:
            staged.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
