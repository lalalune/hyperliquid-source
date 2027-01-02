import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

DESTS = {'0x3d35430': ['0x4182530', '0x41c6110', '0x7b98e7'], '0x5aaf000': ['0x52b2d80', '0x57cf860', '0x93a26c']}
STARTS = [64181296, 95088640]
START = 0x5AAF000


class AbciRmpL1mapTokenPxsSerializeField115(unittest.TestCase):
    def test_body_bindings_census_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([r["start"] for r in data["records"]], STARTS)
        windows = byte_progress.load_registry(REPO)["windows"]
        for rec in data["records"]:
            body = (PACKET / "bodies.bin").read_bytes()[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            self.assertEqual((rec["end"] - rec["start"], len(body)), (280, 280))
            off = text["offset"] + rec["start"] - text["address"]
            native = node[off:off + 280]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            result = byte_progress.compare(body, native, rec["relocations"])
            self.assertTrue(result["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual([l["rodata"] for l in rec["links"] if "rodata" in l], ["token_to_approx_usdc_pxs"])
            self.assertEqual(sorted({l["callee"] for l in rec["links"] if "callee" in l}),
                             ["rmp collect_seq over the L1Map pair iterator", "rmp str writer"])
            self.assertEqual(data["census"]["rmp_l1map_token_pxs_serialize_field_%x" % rec["start"]],
                             ["0x293c520", "0x3d35430", "0x5aaf000"])
            dests = sorted(set(l["destination"] for l in rec["links"]))
            self.assertEqual(dests, DESTS[hex(rec["start"])])
            self.assertEqual(rec["row_literals"], [])
            self.assertTrue(all(c == "abci" for p in rec["caller_chain"] for _, c in p["windows"]))
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-rmp-l1map-token-pxs-serialize-field-%x" % rec["start"]])
        self.assertEqual(len(data["controls"]), 2)
        self.assertFalse(any(r["relocation_qualified"] for r in data["controls"]))


if __name__ == "__main__":
    unittest.main()
