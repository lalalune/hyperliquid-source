"""RE-010 #3924: verify central SpotUser membership handler at 0x2ceb570 (901 B)."""
import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-central-spot-user"
SPEC = importlib.util.spec_from_file_location("spot_user_central_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


def rustc_ready():
    if shutil.which("rustc") is None:
        return False
    out = subprocess.run(
        ["rustc", "+1.95.0", "--print", "target-libdir", "--target", "x86_64-unknown-linux-gnu"],
        capture_output=True, text=True, check=False,
    )
    return out.returncode == 0 and Path(out.stdout.strip()).is_dir()


class CentralSpotUser115(unittest.TestCase):
    def test_manifest_and_registration(self):
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        copy = record["copies"][0]
        self.assertEqual((copy["start"], copy["end"]), (0x2CEB570, 0x2CEB8F5))
        self.assertEqual(copy["non_relocation_diffs"], 0)
        self.assertEqual(copy["non_relocation_equal_bytes"], 877)
        self.assertTrue(copy["cfi_equal"])

        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        shard = "research/byte-windows/fp-action-dispatch.json"
        self.assertIn(shard, index["shards"])
        windows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        matches = [w for w in windows if w["start"] < 0x2CEB8F5 and w["end"] > 0x2CEB570]
        self.assertEqual(len(matches), 1)
        w = matches[0]
        self.assertEqual(w["id"], "node115-fp-action-dispatch-spot-user-2ceb570")
        self.assertEqual((w["start"], w["end"]), (0x2CEB570, 0x2CEB8F5))
        self.assertEqual(w["component"], "action-dispatch")
        self.assertEqual(w["target"], "node115")
        self.assertEqual(w["target_body_sha256"], copy["target_sha256"])
        orig = w
        while isinstance(orig, dict) and ROOT / orig["evidence"] != PACKET / "records.json" and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["relocations"], {"path": orig["evidence"], "pointer": ["copies", 0, "relocations"]})

        for name, field in [("records.json", orig["evidence"]), ("rebuilt.hex", orig["source"]["path"])]:
            path = PACKET / name
            self.assertEqual(ROOT / field, path)
            self.assertEqual(index["evidence_sha256"][field], hashlib.sha256(path.read_bytes()).hexdigest())

        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8').strip())
        self.assertEqual(len(body), 901)
        self.assertEqual(hashlib.sha256(body).hexdigest(), orig["source"]["body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), record["rebuilt"]["sha256"])

    @unittest.skipUnless(v.NODE.exists(), "node #115 binary unavailable")
    def test_committed_body_and_mutations(self):
        target_body, target_cfi = v.check_target()
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        copy = record["copies"][0]
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8').strip())
        self.assertEqual(v.sha256(target_body), copy["target_sha256"])
        self.assertEqual(target_cfi, copy["cfi_ops"])
        rels = [
            {"offset": r["offset"], "width": r["width"], "kind": r["kind"],
             "addend": r["addend"], "symbol": r["symbol"]}
            for r in copy["relocations"]
        ]
        enriched, raw_eq, diffs = v.compare(body, rels, target_body)
        self.assertEqual(enriched, copy["relocations"])
        self.assertEqual(raw_eq, copy["raw_equal_bytes"])
        self.assertEqual(diffs, copy["differing_offsets"])

        # Mutation control: corrupting a non-relocation byte must fail
        mut = bytearray(body)
        mut[0] ^= 1
        with self.assertRaises(ValueError):
            v.compare(bytes(mut), rels, target_body)
        # Mutation control: swapping lookup and remove symbols must fail
        swapped = [dict(r) for r in rels]
        swapped[1]["symbol"], swapped[3]["symbol"] = swapped[3]["symbol"], swapped[1]["symbol"]
        with self.assertRaises(ValueError):
            v.compare(body, swapped, target_body)

    @unittest.skipUnless(v.NODE.exists() and rustc_ready(), "requires node #115 and rustc 1.95.0")
    def test_fresh_two_build_rebuild(self):
        v.main([])


if __name__ == "__main__":
    unittest.main()
