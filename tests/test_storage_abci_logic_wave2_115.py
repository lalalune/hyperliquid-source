import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-009-node115-storage-abci-logic-wave2-byte-matches"
)


class TestStorageAbciLogicWave2ByteMatches115(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("7/7 relocation-qualified, 3990 B (3380 raw-equal, 0 100%-raw", res.stdout)
        self.assertIn("storage 2w/1105B, abci 5w/2885B", res.stdout)
        self.assertIn("4/4 negative controls rejected", res.stdout)

    def test_repeated_measurement_needs_the_one_registered_row(self) -> None:
        spec = importlib.util.spec_from_file_location("storage_abci_wave2", PACKET_DIR / "verify.py")
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        body = "ab" * 32
        own = [{"start_va": "0x100", "end_va": "0x110", "label": "local", "component": "storage", "target_sha256": body}]
        row = {"id": "node115-local", "target": "node115", "component": "storage",
               "start": 0x100, "end": 0x110, "target_body_sha256": body}
        again = {"start": "0x100", "bytes": 16}
        with tempfile.TemporaryDirectory() as tmp:
            verify.REPO = Path(tmp)
            peer = Path(tmp) / "research/work-items/peer-wave/records.json"
            peer.parent.mkdir(parents=True)

            def check(registered, measured):
                (Path(tmp) / "research/byte-windows.json").write_text(
                    json.dumps({"schema_version": 1, "windows": registered}))
                peer.write_text(json.dumps([measured]))
                verify.live_registry.cache_clear()
                verify.check_disjointness(own, {})

            check([row], again)
            check([row], dict(again, target_sha256=body))
            registry, sibling = "overlap with byte-windows.json", "overlap with sibling packet peer-wave"
            for message, registered, measured in (
                (sibling, [], again),
                (sibling, [row], dict(again, target_sha256="0" * 64)),
                (sibling, [row], dict(again, bytes=15)),
                (registry, [dict(row, target_body_sha256="0" * 64)], again),
                (registry, [dict(row, component="abci")], again),
                (registry, [dict(row, dependency="rust-std")], again),
                (registry, [dict(row, end=0x10F)], again),
            ):
                with self.subTest(registered=registered, measured=measured):
                    with self.assertRaisesRegex(AssertionError, message):
                        check(registered, measured)

    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-abci-logic-wave2-byte-matches/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'records.json', 'verify.py'])
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
