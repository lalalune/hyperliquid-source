import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields"
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

EXPECT = [(90660496, 'validator_to_state', 48, 298, ['0x52d60f0', '0x57cf860', '0x929516']), (90649584, 'user_states', 48, 298, ['0x52a2760', '0x57cf860', '0x9290e5']), (90651056, 'retired_signers', 56, 286, ['0x52e9950', '0x57cf860', '0x92944f']), (90663984, 'proposals', 160, 298, ['0x52a1d50', '0x57cf860', '0x9293f1']), (64184048, 'validator_to_state', 48, 298, ['0x418c940', '0x41c6110', '0x7ba13f']), (64154288, 'user_states', 48, 298, ['0x418fb70', '0x41c6110', '0x7b9caf']), (64171008, 'retired_signers', 56, 286, ['0x412c6c0', '0x41c6110', '0x7ba078']), (64162448, 'proposals', 160, 298, ['0x417d5a0', '0x41c6110', '0x7ba01a'])]


class AbciRmpL1mapStakingWideRowSerializeFields115(unittest.TestCase):
    def test_bodies_keys_callers_controls_and_registry(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        blob = (PACKET / "bodies.bin").read_bytes()
        windows = byte_progress.load_registry(REPO)["windows"]
        self.assertEqual(len(data["records"]), len(EXPECT))
        for rec, (start, key, stride, size, dests) in zip(data["records"], EXPECT):
            self.assertEqual((rec["start"], rec["key"], rec["row_stride"], rec["end"] - rec["start"]), (start, key, stride, size))
            body = blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]
            off = text["offset"] + start - text["address"]
            native = node[off:off + size]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertTrue(byte_progress.compare(body, native, rec["relocations"])["relocation_qualified"])
            bad = bytearray(body)
            bad[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), native, rec["relocations"])["relocation_qualified"])
            self.assertEqual([l["rodata"] for l in rec["links"] if "rodata" in l], [key])
            self.assertEqual(sorted(set(l["destination"] for l in rec["links"])), dests)
            self.assertTrue(all(c == "abci" for p in rec["caller_chain"] for _, c in p["windows"]))
            if "copy_of" in rec:
                self.assertTrue(rec["row_binding"])
                self.assertTrue(all("0x3c13960" in p["path"] for p in rec["caller_chain"]))
            hits = [w["id"] for w in windows if w["start"] < rec["end"] and w["end"] > rec["start"]]
            self.assertEqual(hits, ["node115-fp-abci-rmp-l1map-%s-serialize-field-%x" % (key.replace("_", "-"), start)])
        self.assertEqual(len(data["controls"]), 3)
        self.assertFalse(any(v for r in data["controls"] for v in r["relocation_qualified"].values()))


if __name__ == "__main__":
    unittest.main()
