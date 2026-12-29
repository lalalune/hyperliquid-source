"""RE-001: node #115 rayon::iter::collect::collect_with_consumer (0x564b740, 446 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-rayon-collect-with-consumer-564b740"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("rayon_collect_with_consumer_564b740_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RayonCollectWithConsumer564b740Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 446)
        self.assertEqual(res["non_relocation_bytes"], 382)
        self.assertEqual(res["equal_non_relocation_bytes"], 382)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 9)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x564b740")
        self.assertEqual(self.doc["target"]["va_end"], "0x564b8fe")
        self.assertEqual(self.doc["target"]["bytes"], 446)
        self.assertEqual(self.doc["target"]["fde_index"], 108202)
        self.assertEqual(self.doc["target"]["fde_va"], "0x1367474")
        self.assertEqual(self.doc["target"]["cie_va"], "0x103d604")
        self.assertEqual(self.doc["target"]["lsda"], "0x3bac04")
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["lsda_equal"])
        self.assertTrue(self.doc["rodata_cap_equal"])
        self.assertTrue(self.doc["rodata_fmt_equal"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 16)

    def test_registered_once_with_pinned_evidence(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        found = []
        for path in ["research/byte-windows.json", *index["shards"]]:
            for row in json.loads((ROOT / path).read_bytes())["windows"]:
                if row["target"] == "node115" and row["start"] < 0x564B8FE and 0x564B740 < row["end"]:
                    found.append(row)
        row, = found
        self.assertEqual((row["id"], row["start"], row["end"], row["dependency"]),
                         ("node115-vendored-rayon-collect-with-consumer-564b740", 0x564B740, 0x564B8FE, "vendored-crates"))
        self.assertEqual(row["target_body_sha256"], self.doc["target"]["body_sha256"])
        # Without these digests tools/byte_progress.py refuses the whole registry.
        for path in (row["evidence"], row["source"]["path"]):
            self.assertEqual(index["evidence_sha256"].get(path),
                             hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), path)

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 11)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-rayon-collect-with-consumer-564b740/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'offline.log', 'verify.py'])
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
