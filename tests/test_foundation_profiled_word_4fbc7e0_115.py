"""RE-012 packet: node #115 profiled-mutex word snapshot 0x4fbc7e0 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-foundation-profiled-word-4fbc7e0"
SPEC = importlib.util.spec_from_file_location("profiled_word_4fbc7e0_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ProfiledWordSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.body = (PACKET / VERIFY.BODY).read_bytes()
        cls.record = json.loads((PACKET / "records.json").read_text())["records"][0]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-foundation-profiled-word-4fbc7e0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'model-word-snapshot.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/base/Cargo.toml', 'model/base/src/lib.rs', 'model/logs/Cargo.toml', 'model/logs/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/connections.rs', 'model/node/src/main.rs', 'model/node/src/profiled_mutex.rs', 'model/sampler/Cargo.toml', 'model/sampler/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip("*")).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_rederive(self):
        fresh = VERIFY.build(self.target, self.body)
        for key, value in fresh.items():
            self.assertEqual(self.record[key], value, key)

    def test_numbers(self):
        r = self.record
        self.assertEqual((r["bytes"], r["relocation_bytes"], len(r["relocations"])), (269, 44, 11))
        self.assertEqual(r["non_relocation_difference_offsets"], [])
        self.assertEqual(len(r["operand_pairs"]), 7)
        self.assertEqual(len(set(r["operand_pairs"].values())), 7)
        self.assertTrue(r["model_lsda_equal"])
        self.assertEqual(len(r["lsda"]["call_sites"]), 4)

    def test_mutation_rejected(self):
        body = bytearray(self.body)
        body[0x0] ^= 0x01
        with self.assertRaises(ValueError):
            fresh = VERIFY.build(self.target, bytes(body))
            VERIFY.require(fresh["non_relocation_difference_offsets"] == [], "non-relocation bytes differ")

    def test_registered_window(self):
        found = []
        for shard in json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                if w["id"] == "node115-fp-foundation-profiled-word-4fbc7e0":
                    found.append(w)
        self.assertEqual(len(found), 1)
        w = found[0]
        self.assertEqual((w["start"], w["end"], w["component"]), (0x4fbc7e0, 0x4fbc8ed, "foundation"))
        self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], self.record["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
