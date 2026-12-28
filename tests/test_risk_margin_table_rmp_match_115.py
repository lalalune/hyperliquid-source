import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-margin-table-rmp-match"
SHARD = ROOT / "research/byte-windows/fp-risk.json"
INDEX = ROOT / "research/byte-windows.json"
NODE = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402
import test_committed_evidence_text as ev_text  # noqa: E402
from vaults_registry_i3925 import overlaps  # noqa: E402

EXPECTED_IDS = [
    ("node115-risk-margin-table-writer-274e900", 0x274E900, "research/work-items/RE-007-i3916-margin-table-writer-lower/records-274e900.json"),
    ("node115-risk-margin-vec-writer-38b60e0", 0x38B60E0, "research/work-items/RE-007-risk-margin-vec-writer/records.json"),
    ("node115-risk-margin-table-writer-4d71b30", 0x4D71B30, "research/work-items/RE-007-i3916-margin-table-writer-lower/records-4d71b30.json"),
]


class RiskMarginTableRmpMatch115(unittest.TestCase):
    def test_manifest_covers_every_packet_file(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        listed = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, rel = line.split("  ", 1)
            self.assertNotIn(rel, listed, f"duplicate manifest entry {rel}")
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest target {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), digest, rel)
            listed[rel] = digest
        actual = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(listed), actual)

    def test_verify_check_and_self_test(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check", "--self-test"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHECK OK:", proc.stdout)
        self.assertIn("SELF-TEST OK:", proc.stdout)

    def test_registry_superseded_windows_and_unwinds(self):
        shard = json.loads(SHARD.read_bytes().decode("utf-8"))
        by_id = {w["id"]: w for w in shard["windows"]}
        index = json.loads(INDEX.read_bytes().decode("utf-8"))
        ev_pins = index["evidence_sha256"]
        target = uc.load_target()
        writer_bytes = (PACKET / "writer.bin").read_bytes()
        records_doc = json.loads((PACKET / "records.json").read_bytes().decode("utf-8"))

        self.assertEqual(ev_pins["research/work-items/RE-007-i3916-margin-table-rmp-match/writer.bin"],
                         hashlib.sha256(writer_bytes).hexdigest())
        self.assertEqual(ev_pins["research/work-items/RE-007-i3916-margin-table-rmp-match/records.json"],
                         hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest())
        self.assertEqual(overlaps(INDEX), [])

        for idx, (wid, start, prior_ev) in enumerate(EXPECTED_IDS):
            row = by_id[wid]
            self.assertEqual(row["start"], start)
            self.assertEqual(row["end"], start + 1263)
            self.assertEqual(row["evidence"], "research/work-items/RE-007-i3916-margin-table-rmp-match/records.json")
            self.assertEqual(row["source"]["path"], "research/work-items/RE-007-i3916-margin-table-rmp-match/writer.bin")
            self.assertEqual(row["relocations"]["pointer"], ["records", idx, "relocations"])
            # Verbatim prior_candidate preserved
            self.assertIn("prior_candidate", row)
            prior = row["prior_candidate"]
            self.assertEqual(prior["id"], wid)
            self.assertEqual(prior["start"], start)
            self.assertEqual(prior["end"], start + 1263)
            self.assertEqual(prior["evidence"], prior_ev)
            # Zero non-relocation byte diffs + 26/26 unlinked zero placeholders
            relocs = records_doc["records"][idx]["relocations"]
            self.assertEqual(len(relocs), 26)
            for rel in relocs:
                self.assertEqual(writer_bytes[rel["offset"] : rel["offset"] + 4], b"\x00\x00\x00\x00")
            comp = records_doc["records"][idx]["comparison"]
            self.assertTrue(comp["relocation_qualified"])
            self.assertEqual(comp["equal_non_relocation_bytes"], 1159)
            self.assertEqual(comp["non_relocation_bytes"], 1159)
            self.assertEqual(comp["non_relocation_difference_offsets"], [])
            # Validated equal unwind record
            uw = row["unwind"]
            self.assertEqual(uw["result"], "equal")
            self.assertEqual(uw["record"], "25a7fa041af02a89")
            self.assertEqual(uw["fde_bytes"], 84)
            self.assertEqual(uw["lsda_bytes"], 44)
            ur.validate_unwind_record(uw, start, target)

    def test_committed_evidence_text_clean(self):
        for path in [
            PACKET / "README.md",
            PACKET / "records.json",
            PACKET / "offline.log",
            PACKET / "MANIFEST.sha256",
            SHARD,
            INDEX,
        ]:
            _, fault = ev_text.examine(path)
            self.assertIsNone(fault, f"{path}: {fault}")


if __name__ == "__main__":
    unittest.main()
