"""Offline regression controls for the node #115 preflight release selector."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-high-preflight-drop"


class PreflightRelease(unittest.TestCase):
    def test_registration(self):
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        shard = "research/byte-windows/fp-action-dispatch.json"
        self.assertIn(shard, index["shards"])
        rows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        row, = [w for w in rows if w["start"] < 0x562659B and w["end"] > 0x5626580]
        self.assertEqual((row["start"], row["end"]), (0x5626580, 0x562659B))
        while "prior_candidate" in row and "relocations" not in row:
            row = row["prior_candidate"]
        self.assertEqual(row["relocations"], {"path": row["evidence"], "pointer": ["relocations"]})
        for name, field in [("records.json", row["evidence"]), ("rebuilt.hex", row["source"]["path"])]:
            path = PACKET / name
            self.assertEqual(ROOT / field, path)
            self.assertEqual(index["evidence_sha256"][field], hashlib.sha256(path.read_bytes()).hexdigest())
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(record["linked"]["body"], body.hex())
        self.assertEqual(hashlib.sha256(body).hexdigest(), row["source"]["body_sha256"])
        self.assertEqual(record["target_sha256"], row["target_body_sha256"])
        self.assertEqual(record["differing_offsets"], [13, 14, 15, 22, 23])

    @unittest.skipUnless(importlib.util.find_spec("elftools") and shutil.which("readelf")
                         and (ROOT / "artifacts/node/115/hl-node").exists(), "requires ELF inputs")
    def test_both_release_edges(self):
        spec = importlib.util.spec_from_file_location("preflight_release", PACKET / "verify.py")
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        link = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["linked"]
        node = check.target()
        self.assertEqual(check.compare(link, node), [13, 14, 15, 22, 23])
        self.assertEqual(check.controls(link, node)["rejected_target_mutations"], 27)
        for i in range(2):
            for field in ["kind", "width", "offset", "addend", "rebuilt_destination"]:
                fields = [r.copy() for r in link["fields"]]
                fields[i][field] += 1
                with self.subTest(edge=i, field=field), self.assertRaises(ValueError):
                    check.compare(dict(link, fields=fields), node)
            bad = bytearray.fromhex(link["body"])
            bad[link["fields"][i]["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "linked Drop method"):
                check.compare(dict(link, body=bad.hex()), node)

    def test_two_links_and_inverse_nesting(self):
        if not (shutil.which("rustup") and shutil.which("readelf") and importlib.util.find_spec("elftools")):
            self.skipTest("requires rustup, binutils and pyelftools")
        if subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "rustc"],
                          capture_output=True).returncode:
            self.skipTest("requires installed rustc 1.95.0")
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("requires node #115")
        subprocess.run([sys.executable, PACKET / "verify.py"], cwd=ROOT, check=True)
