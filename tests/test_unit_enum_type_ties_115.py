"""The types behind four variant-name lists of node #115 (#11362)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-unit-enum-type-ties"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path[:0] = [str(ROOT / "tools"), str(OWNERS)]
import byte_progress  # noqa: E402
import moved  # noqa: E402

spec = importlib.util.spec_from_file_location("unit_enum_type_ties", PACKET / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
OWNER = {"ProposalCategory": "staking", "BoleOperation": "exchange", "SignatureTrackerName": "action-wire", "DexDisabledState": "dex-registry"}


@unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary required")
class UnitEnumTypeTies115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = V.M.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        base = json.loads((V.BASE / "records.json").read_text(encoding='utf-8'))
        cls.copies = [d for d in base["decoders"] if not d["type"]]

    def test_records_reproduce(self):
        ties, rows = V.compute(self.t, self.copies)
        self.assertEqual((ties, rows), (self.doc["ties"], self.doc["decoders"]))
        self.assertEqual([len(ties[k]) for k in V.TYPES], [3] * 4)
        self.assertEqual([sum(r["type"] == k for r in rows) for k in V.TYPES], [10, 10, 10, 5])

    def test_registry_owner(self):
        by_start = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115"}
        mine = {int(r["start"], 16): r for r in self.doc["decoders"]}
        for a, r in mine.items():
            w = by_start[a]
            self.assertEqual((w["component"], w.get("dependency")), (OWNER[r["type"]], None), hex(a))
        old = {w["start"]: w["component"] for w in moved.restore([by_start[a] for a in mine])}
        self.assertEqual({a: old[a] for a in (0x23C1D60, 0x241C5B0, 0x3D4F010, 0x23C1930)},
                         {0x23C1D60: "foundation", 0x241C5B0: "action-wire", 0x3D4F010: "dex-registry", 0x23C1930: "action-wire"})

    # ---- negative controls ----

    def test_control_exchanged_lists(self):
        """Give one Proposal decoder the list of BoleAction: a list then has two types."""
        bad = json.loads(json.dumps(self.copies))
        names = {x["start"]: x["variants"] for x in bad}
        next(x for x in bad if x["start"] == "0x241c5b0")["variants"] = names["0x269baf0"]
        with self.assertRaises(AssertionError):
            V.compute(self.t, bad)

    def test_control_untied_list(self):
        """Without the tied Proposal decoders nothing names the type of the GovProposeAction ones."""
        few = [x for x in self.copies if x["start"] in ("0x23c1930", "0x23c1bc0")]
        with self.assertRaises(AssertionError):
            V.compute(self.t, few)

    def test_control_changed_type_text(self):
        """One changed letter in the target text leaves the type without a reader."""
        t = V.M.Target()
        at = t.data.index(b"enum BoleOperation")
        t.data = t.data[:at + 5] + b"X" + t.data[at + 6:]
        with self.assertRaises(AssertionError):
            V.text_ties(V.Code(t), "BoleOperation")

    def test_manifest(self):
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
