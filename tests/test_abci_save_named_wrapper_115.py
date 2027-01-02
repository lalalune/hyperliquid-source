import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-save-named-wrapper"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

START = 0x2C7D760


class AbciSaveNamedWrapper115(unittest.TestCase):
    def test_body_bindings_census_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        body = (PACKET / "bodies.bin").read_bytes()
        rec, = data["records"]
        self.assertEqual((rec["start"], rec["end"], len(body)), (START, START + 489, 489))
        off = text["offset"] + START - text["address"]
        native = node[off:off + 489]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
        result = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["equal_non_relocation_bytes"], 405)
        bad = bytearray(body)
        bad[0] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
        dests = {l["destination"] for l in rec["links"]}
        self.assertTrue({"0x26a55a0", "0x141e3a0", "0x5c87d50", "0x64f06c0", "0x1680c30"} <= dests)
        self.assertEqual(sorted(l["rodata"] for l in rec["links"] if "rodata" in l),
                         ["called `Result::unwrap()` on an `Err` value", "json", "json", "rmp",
                          "\xc0\x01.\xc0\x00", "\xc0\x12/hyperliquid_data/\xc0\x00"])
        site, = rec["call_sites"]
        self.assertEqual((site["site"], site["caller_location"]["file"], site["caller_location"]["line"]),
                         ("0x2d26530", "l1/src/abci/engine.rs", 316))
        self.assertEqual(data["census"], ["0x2c7d760"])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))
        windows = byte_progress.load_registry(REPO)["windows"]
        hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
        self.assertEqual(hits, ["node115-fp-abci-save-named-wrapper-2c7d760"])


if __name__ == "__main__":
    unittest.main()
