"""RE-010 #3924. SystemSpotSend unwind release controls for node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-high-spot-send-drop"


class SpotSendDrop(unittest.TestCase):
    def test_registration(self):
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        shard = "research/byte-windows/fp-action-dispatch.json"
        self.assertIn(shard, index["shards"])
        rows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        row, = [w for w in rows if w["start"] < 0x5946451 and w["end"] > 0x5946430]
        self.assertEqual((row["start"], row["end"]), (0x5946430, 0x5946451))
        orig = row
        while isinstance(orig, dict) and ROOT / orig["evidence"] != PACKET / "records.json" and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["relocations"], {"path": orig["evidence"], "pointer": ["relocations"]})
        for name, field in [("records.json", orig["evidence"]), ("rebuilt.hex", orig["source"]["path"])]:
            path = PACKET / name
            self.assertEqual(ROOT / field, path)
            self.assertEqual(index["evidence_sha256"][field], hashlib.sha256(path.read_bytes()).hexdigest())
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertNotIn("registry+", (PACKET / "Cargo.lock").read_text(encoding='utf-8'))
        for name, digest in record["inputs"].items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(record["linked"]["body"], body.hex())
        self.assertEqual(hashlib.sha256(body).hexdigest(), orig["source"]["body_sha256"])
        self.assertEqual(record["target_sha256"], row["target_body_sha256"])
        self.assertEqual(record["differing_offsets"], [7, 8, 28, 29, 30])

    @unittest.skipUnless(importlib.util.find_spec("elftools") and
                         (ROOT / "artifacts/node/115/hl-node").exists(), "requires ELF inputs")
    def test_release_tails(self):
        spec = importlib.util.spec_from_file_location("spot_release", PACKET / "verify.py")
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        link = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["linked"]
        node = check.target()
        self.assertEqual(check.compare(link, node), [7, 8, 28, 29, 30])
        self.assertEqual(check.controls(link, node)["rejected_target_mutations"], 33)
        for i in range(2):
            for field in ["kind", "width", "offset", "addend", "symbol_value"]:
                fields = [r.copy() for r in link["fields"]]
                fields[i][field] += 1
                with self.subTest(edge=i, field=field), self.assertRaises(ValueError):
                    check.compare(dict(link, fields=fields), node)
            bad = bytearray.fromhex(link["body"])
            bad[link["fields"][i]["offset"]] ^= 1
            with self.assertRaises(ValueError):
                check.compare(dict(link, body=bad.hex()), node)
        with check.NODE.open("rb") as stream:
            elf = check.ELFFile(stream)
            with self.assertRaisesRegex(ValueError, "RELATIVE"):
                check.check_got(elf, check.SLOT, check.FREE + 1)
