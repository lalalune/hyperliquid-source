"""Offline verification & negative controls for RE-012-i3929-hl-node-docker-delivery (#3929)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3929-hl-node-docker-delivery"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_verifier():
    spec = importlib.util.spec_from_file_location("i3929_docker_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HlNodeDockerDelivery115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verifier()
        cls.sbom = json.loads((PACKET / "sbom.json").read_text(encoding="utf-8"))

    def test_manifest_and_live_verification(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3929-hl-node-docker-delivery/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'acceptance.sh', 'container-acceptance.log', 'container-trades.log', 'offline.log', 'sbom.json', 'verify.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), expected, rel)

        live = self.mod.verify(ROOT)
        self.assertEqual(live["target_sha256"], TARGET_SHA256)
        self.assertEqual(self.sbom["target_sha256"], TARGET_SHA256)
        self.assertEqual(live["remote_source_packages"], [])
        self.assertEqual(live["vendored_missing_license"], [])
        self.assertEqual(live["license_errors"], [])
        self.assertEqual(live["first_party_missing_license_count"], 0)
        self.assertEqual(self.sbom["first_party_missing_license_count"], 0)
        self.assertGreaterEqual(live["linked_top_level_src_dirs"], 310)
        self.assertGreaterEqual(live["total_locked_packages"], 350)

    def test_negative_controls_reject_insecure_dockerfile_and_bad_licenses(self):
        good_df = (ROOT / "src/hl-node/Dockerfile").read_text(encoding="utf-8")
        self.assertEqual(self.mod.check_dockerfile_text(good_df), [])

        # Removing third-party notice collection must fail
        self.assertTrue(self.mod.check_dockerfile_text(good_df.replace("collect-notices.sh", "true")))
        # Removing --offline must fail
        self.assertTrue(self.mod.check_dockerfile_text(good_df.replace("--offline", "")))
        # Removing @sha256 digest pin must fail
        self.assertTrue(self.mod.check_dockerfile_text(good_df.replace("@sha256:", ":latest #")))
        # Running as root must fail
        self.assertTrue(self.mod.check_dockerfile_text(good_df + "\nUSER root\n"))
        # Adding proprietary curl download must fail
        self.assertTrue(self.mod.check_dockerfile_text(good_df + "\nRUN curl https://example.invalid/hl-visor\n"))

        # License checks reject copyleft-only and missing vendored licenses
        self.assertIsNone(self.mod.check_license_spdx("MIT OR Apache-2.0", is_vendored=True))
        self.assertIsNotNone(self.mod.check_license_spdx("GPL-3.0-only", is_vendored=True))
        self.assertIsNotNone(self.mod.check_license_spdx(None, is_vendored=True))
        self.assertIsNotNone(self.mod.check_license_spdx(None, is_vendored=False))

    def test_changed_logs_are_rejected(self):
        log = (PACKET / "container-acceptance.log").read_text(encoding="utf-8")
        trades = (PACKET / "container-trades.log").read_text(encoding="utf-8")
        self.assertEqual(self.mod.check_logs(log, trades), [])
        binary = log.split("binary_sha256_2=")[1][:64]
        root = trades.split("height 4 root ")[2][:66]
        for old, new in (
            (f"binary_sha256_2={binary}", "binary_sha256_2=" + "0" * 64),
            ("image_2=", "image_3="),
            ("libssl.so.3 => /lib/", "libssl.so.3 => not found "),
            ("native notice: librocksdb-sys-", "NO NOTICE: librocksdb-sys-"),
            ("Container exit code after SIGKILL: 137", "Container exit code after SIGKILL: 0"),
            ("rocksdb_shard=Exchange ", "rocksdb_shard=missing "),
            ("rocksdb_shard=Rpc ", "rocksdb_shard=missing "),
            ("visor_abci_state=OK", "visor_abci_state=MISSING"),
            ("healthcheck_probe=OK", "healthcheck_probe=FAIL"),
            ("exit code: 4", "exit code: 0"),
        ):
            self.assertIn(old, log)
            self.assertTrue(self.mod.check_logs(log.replace(old, new), trades), old)
        head, tail = trades.rsplit("height 4 root " + root, 1)
        for bad in (head + "height 4 root 0x" + "0" * 64 + tail, trades.replace("PASS", "FAIL"), trades.replace("image sha256:", "image sha256:0")):
            self.assertTrue(self.mod.check_logs(log, bad))


if __name__ == "__main__":
    unittest.main()
