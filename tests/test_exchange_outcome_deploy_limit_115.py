"""Node #115 exchange outcome deploy limit 0x3c0a180: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-exchange-outcome-deploy-limit"
EXPECTED = ("1/1 complete FDEs relocation-qualified (0 raw-equal), 476 target bytes, "
            "461 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "5 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class ExchangeOutcomeDeployLimit115Test(unittest.TestCase):
    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(has_toolchain(), "rustc 1.95.0 is not installed")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_and_windows(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["status"]) for r in doc["records"]],
                         [(0x3C0A180, 0x3C0A35C, "relocation-qualified")])
        self.assertTrue(all(r["component"] == "exchange" for r in doc["records"]))

    def test_corrupted_body_is_rejected(self):
        bodies = PACKET / "bodies.bin"
        original = bodies.read_bytes()
        try:
            bodies.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertNotEqual(run().returncode, 0)
        finally:
            bodies.write_bytes(original)

    def test_wrong_literal_is_rejected(self):
        config = PACKET / "packet.json"
        original = config.read_text()
        try:
            doc = json.loads(original)
            doc["windows"][0]["literals"] = list(reversed(doc["windows"][0]["literals"]))
            config.write_text(json.dumps(doc, indent=1) + chr(10))
            self.assertNotEqual(run().returncode, 0)
        finally:
            config.write_text(original)

    def test_manifest_matches_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-010-node115-exchange-outcome-deploy-limit/README.md', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/bodies.bin', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callee_compare.sh', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/caller_strings.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callers.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi.sh', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi_compare.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/offline.log', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/packet.json', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/records.json', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/register.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/verify.py', 'src/node115-exchange-outcome-deploy-limit/Cargo.lock', 'src/node115-exchange-outcome-deploy-limit/Cargo.toml', 'src/node115-exchange-outcome-deploy-limit/src/main.rs', 'tests/test_exchange_outcome_deploy_limit_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
