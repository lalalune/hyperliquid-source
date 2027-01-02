"""RE-010. Cross-check independent #115 admissions and both transfer residuals."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKETS = ROOT / "research/work-items"
FREEZE = PACKETS / "RE-010-node115-dispatch-admission/freeze"
BOLE = PACKETS / "RE-010-node115-evm-handlers/system-bole"
TRANSFERS = PACKETS / "RE-010-node115-send-asset-wrappers/transfer-residuals"
SPEC = importlib.util.spec_from_file_location("transfer_residuals_115", TRANSFERS / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)
from byte_progress import load_registry


def bodies(packet):
    raw = bytes.fromhex((packet / "rebuilt.hex").read_text(encoding='utf-8'))
    report = json.loads((packet / "records.json").read_bytes())
    if report["target_sha256"] != proof.d.SHA:
        raise ValueError("wrong node")
    for row in report["builds"]:
        offset = row["offset"]
        yield row, raw[offset:offset + row["end"] - row["start"]]


class FreezeAndTransfers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.d.read_target(proof.d.NODE.read_bytes())

    def target(self, row):
        start, end = row["start"], row["end"]
        self.assertEqual(self.image.exact_fde(start), (start, end))
        offset = self.image.offset(start)
        result = self.image.blob[offset:offset + end - start]
        self.assertEqual(proof.d.digest(result), row["target_sha256"])
        return result

    def test_independent_builds_and_unique_coverage(self):
        wanted = {0x2c202b0, 0x3c48920, 0x2c0ba40, 0x29491d0, 0x543a8a0}
        windows = [w for w in load_registry(ROOT)["windows"]
                   if w["target"] == "node115" and w["start"] in wanted]
        self.assertCountEqual([w["start"] for w in windows], wanted)
        for packet in (FREEZE, BOLE):
            for row, body in bodies(packet):
                start = row["start"]
                wanted.remove(start)
                registered, = [w for w in windows if w["start"] == start]
                self.assertEqual(registered["end"], row["end"])
                target = self.target(row)
                src = registered["source"]
                blob = (ROOT / src["path"]).read_bytes()
                if src.get("encoding", "hex") == "hex":
                    blob = bytes.fromhex(blob.decode("ascii"))
                excerpt = blob[src["offset"]:src["offset"] + len(target)]
                reloc = registered.get("relocations")
                if reloc is None:
                    # Every field is filled in: the registered row has to be raw-equal.
                    self.assertEqual(excerpt, target)
                    fields = []
                else:
                    fields = json.loads((ROOT / reloc["path"]).read_bytes())
                    for part in reloc["pointer"]:
                        fields = fields[part]
                if src["path"].startswith(str(packet.relative_to(ROOT))):
                    self.assertEqual(excerpt, body)
                    self.assertEqual(proof.d.digest(body), src["body_sha256"])
                    pairs = list(zip(fields, row["relocations"], strict=True))
                else:
                    # A later packet placed relocation operands into the registered
                    # source and lists a subset of our fields; outside our fields the
                    # registered bytes are ours.
                    own = {r["offset"]: r for r in row["relocations"]}
                    pairs = [(f, own[f["offset"]]) for f in fields]
                    masked = {r["offset"] + i for r in row["relocations"] for i in range(r["width"])}
                    self.assertEqual(len(excerpt), len(body))
                    self.assertEqual([i for i, (a, b) in enumerate(zip(excerpt, body))
                                      if a != b and i not in masked], [])
                    fields = row["relocations"]
                for left, right in pairs:
                    for key in ("offset", "width", "addend"):
                        self.assertEqual(left[key], right[key])
                    # Only the freeze gate differs in GOT relaxation eligibility.
                    expected = 41 if start == 0x2c202b0 and left["kind"] == 9 else left["kind"]
                    self.assertEqual(right["kind"], expected)
                result = proof.d.compare(body, target, fields)
                self.assertTrue(result["relocation_qualified"])
                self.assertEqual(result, row["comparison"])
        self.assertFalse(wanted)

    def test_transfer_effects_keep_all_local_differences(self):
        remaining = {0x2c09980: ("spot", 50), 0x2c0cb20: ("hip", 43)}
        for row, body in bodies(TRANSFERS):
            kind, count = remaining.pop(row["start"])
            target = self.target(row)
            self.assertEqual(proof.d.digest(body), row["source_sha256"])
            result = proof.d.compare(body, target, row["relocations"])
            self.assertFalse(result["relocation_qualified"])
            self.assertEqual(len(result["non_relocation_difference_offsets"]), count)
            self.assertEqual(result, row["comparison"])
            replay = dict(row)
            proof.controls(kind, body, target, replay)
            self.assertEqual(replay, row)
        self.assertFalse(remaining)
