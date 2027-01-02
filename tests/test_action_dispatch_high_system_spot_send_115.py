"""RE-010 #3924. Check distinct timed and recording SystemSpotSend links."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-high-system-spot-send"


class SystemSpotSend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["copies"]

    def test_registration(self):
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        shard = "research/byte-windows/fp-action-dispatch.json"
        self.assertIn(shard, index["shards"])
        windows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        self.assertEqual([r["start"] for r in self.rows], [0x5869130, 0x5868EC0])
        for i, record in enumerate(self.rows):
            start = record["start"]
            window, = [w for w in windows if w["start"] < start + 611 and w["end"] > start]
            self.assertEqual((window["start"], window["end"]), (start, start + 611))
            orig = window
            while isinstance(orig, dict) and ROOT / orig["evidence"] != PACKET / "records.json" and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["relocations"], {"path": orig["evidence"],
                             "pointer": ["copies", i, "linked", "fields"]})
            name = record["copy"] + ".hex"
            for filename, field in [("records.json", orig["evidence"]), (name, orig["source"]["path"])]:
                path = PACKET / filename
                self.assertEqual(ROOT / field, path)
                self.assertEqual(index["evidence_sha256"][field], hashlib.sha256(path.read_bytes()).hexdigest())
            body = bytes.fromhex((PACKET / name).read_text(encoding='utf-8'))
            self.assertEqual(record["linked"]["body"], body.hex())
            self.assertEqual(hashlib.sha256(body).hexdigest(), orig["source"]["body_sha256"])
            self.assertEqual(record["target_sha256"], window["target_body_sha256"])
            self.assertEqual(record["non_relocation_equal"], 559)

    @unittest.skipUnless(importlib.util.find_spec("elftools") and
                         (ROOT / "artifacts/node/115/hl-node").exists(), "requires ELF inputs")
    def test_mutations(self):
        spec = importlib.util.spec_from_file_location("system_spot_send", PACKET / "verify.py")
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        nodes = check.target()
        for i, row in enumerate(self.rows):
            copy, link = row["copy"], row["linked"]
            node = nodes[copy]
            self.assertEqual(check.compare(link, node, copy), row["differing_offsets"])
            self.assertEqual(check.controls(link, node, copy), row["controls"])
            with self.assertRaises(ValueError):
                check.compare(self.rows[1-i]["linked"], node, copy)
            self.assertEqual(len(link["fields"]), 13)
            for j, field in enumerate(link["fields"]):
                for key in ["kind", "width", "offset", "rebuilt", "destination"]:
                    fields = [r.copy() for r in link["fields"]]
                    fields[j][key] += 1
                    with self.subTest(copy=copy, edge=j, key=key), self.assertRaises(ValueError):
                        check.compare(dict(link, fields=fields), node, copy)
                changed = bytearray.fromhex(link["body"])
                changed[field["offset"]] ^= 1
                with self.assertRaisesRegex(ValueError, "compiler destination"):
                    check.compare(dict(link, body=changed.hex()), node, copy)
