"""RE-001 (#3922): node #115 `[u128]` hex-quantity JSON array serializer (0x2967b00, 514 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2967B00, 0x2967D02


def load_verifier():
    spec = importlib.util.spec_from_file_location("u128_hex_seq_json_2967b00_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class U128HexSeqJson2967B00Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, tail_callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 514)
        self.assertEqual(res["raw_equal_bytes"], 421)
        self.assertEqual(res["non_relocation_bytes"], 418)
        self.assertEqual(res["equal_non_relocation_bytes"], 418)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(tail_callers, 1)
        self.assertEqual(rejected, 10)

    def test_target_identity_and_honest_scope(self):
        target = self.doc["target"]
        self.assertEqual(target["sha256"], DIGEST)
        self.assertEqual((target["va_start"], target["va_end"]), ("0x2967b00", "0x2967d02"))
        self.assertEqual((target["bytes"], target["fde_index"]), (514, 33711))
        self.assertEqual((target["fde_va"], target["cie_va"]), ("0xd728e8", "0xca6ed8"))
        self.assertIsNone(target["lsda"])
        self.assertEqual(target["direct_call_count"], 0)
        self.assertEqual(target["tail_call_sites"], ["0x25b8489"])
        self.assertEqual(target["rela_dyn_ref_count"], 0)
        self.assertEqual(
            self.doc["data_witnesses"]["panic_location"],
            "/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/support/serde.rs:48:10",
        )
        self.assertEqual(len(self.doc["external_witnesses"]), 24)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])

    def test_evidence_of_the_shard_is_pinned(self):
        # Without these digests tools/byte_progress.py refuses the whole registry.
        pins = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
        shard = json.loads((ROOT / "research/byte-windows/finished-matches-1226b.json").read_text(encoding="utf-8"))
        for row in shard["windows"]:
            for path in (row["evidence"], row["source"]["path"]):
                self.assertEqual(pins.get(path), hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), path)

    def test_only_the_registered_window_overlaps(self):
        found = []
        paths = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        checked = 0
        for path in paths:
            doc = json.loads(path.read_text(encoding="utf-8"))
            for w in doc.get("windows", []) if isinstance(doc, dict) else doc:
                if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                    checked += 1
                    if w["start"] < END and START < w["end"]:
                        found.append((w["id"], w["start"], w["end"]))
        self.assertGreater(checked, 0)
        self.assertEqual(found, [("node115-vendored-u128-hex-seq-json-2967b00", 0x2967b00, 0x2967d02)])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 10)
        self.assertEqual(self.verifier.check_manifest(), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
