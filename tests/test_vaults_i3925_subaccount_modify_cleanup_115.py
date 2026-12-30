"""Offline checks for the #3925 subaccount cleanup-pad narrowing."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsSubAccountModifyCleanupTests(unittest.TestCase):
    def test_manifest_is_complete_and_exact(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'candidate.bin', 'candidate.dis', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/err.rs', 'harness/l1/src/hash.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/map.rs', 'harness/l1/src/sub_account.rs', 'harness/l1/src/vault.rs', 'offline.log', 'records.json', 'target.bin', 'target.dis', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        entries = [line.split(None, 1) for line in manifest.read_text().splitlines() if line.strip()]
        paths = {rel.strip() for _, rel in entries}
        expected = {str(path.relative_to(PACKET)) for path in PACKET.rglob("*")
                    if path.is_file() and path.name != "MANIFEST.sha256"}
        self.assertEqual(paths, expected)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_records_and_raw_bodies(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(records["target"]["bytes"], 640)
        self.assertEqual(records["candidate"]["bytes"], 573)
        self.assertEqual(records["candidate"]["instructions"], 145)
        self.assertEqual(records["candidate"]["normalized_equal_instructions"], 134)
        self.assertEqual(records["candidate"]["non_equal_opcode_groups"], 6)
        self.assertEqual(records["candidate"]["landing_pad_offsets"], [0x211, 0x216])
        self.assertEqual(len(records["candidate"]["relocations"]), 7)
        self.assertEqual(records["control"]["instructions"], 139)
        self.assertEqual(records["control"]["normalized_equal_instructions"], 96)
        self.assertEqual(records["control"]["landing_pad_offsets"], [0x1FE])
        for name, key in (("target", "target"), ("candidate", "candidate")):
            body = (PACKET / f"{name}.bin").read_bytes()
            self.assertEqual(hashlib.sha256(body).hexdigest(), records[key]["body_sha256"])
            self.assertEqual(len(body), records[key]["bytes"])
        self.assertIn("no registry or gate credit", records["status"])

    def test_candidate_is_the_bounded_borrow_change(self):
        old = (ROOT / "research/work-items/RE-001-i3925-vaults-subaccount-modify-narrow" /
               "harness/l1/src/sub_account.rs").read_text()
        new = (PACKET / "harness/l1/src/sub_account.rs").read_text()
        self.assertEqual(new.replace("if let Some(name) = action.name.as_deref() {",
                                     "if let Some(name) = &action.name {"), old)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("two fresh candidate builds: byte-identical body and relocation records", log)
        self.assertIn("candidate insns 145 target 157 normalized equal 134", log)
        self.assertIn("control insns 139 target 157 normalized equal 96", log)
        self.assertIn("registry windows overlapping 0x366b0d0..0x366b350: "
                      "['node115-i3925-vaults-rename-366b0d0']", log)
        self.assertNotIn("/home/", log)

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts_and_registry_exclusion(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True, check=True)
        self.assertIn("target 0x366b0d0 640 B, 157 insns", result.stdout)
        self.assertIn("target distinct landing pads: 2 ['0x366b324', '0x366b329']", result.stdout)
        self.assertIn("registry windows overlapping 0x366b0d0..0x366b350: "
                      "['node115-i3925-vaults-rename-366b0d0']", result.stdout)


if __name__ == "__main__":
    unittest.main()
