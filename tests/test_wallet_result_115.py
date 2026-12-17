"""Independent checks on the #115 wallet result callers, comparison inputs and anchors."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare
from fde_extents import fde_extents

PACKET = Path("research/work-items/RE-001-node115-wallet-result")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def target(code, a, p):
    return a+p+4+int.from_bytes(code[p:p+4], "little", signed=True)


class WalletResult(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()
        cls.base, cls.text = cls.image.text_bytes()
        cls.ends = {r["start"]: r["end"] for r in fde_extents(cls.image.blob)[1] if r["section"] == ".text"}
        cls.report = json.loads((ROOT / PACKET / "comparison.json").read_bytes())
        cls.measured = {r["start"] for r in cls.report["records"]}

    def body(self, a):
        return self.text[a-self.base:self.ends[a]-self.base]

    def test_calibration_uses_disjoint_fdes(self):
        self.assertEqual(self.report["target_sha256"], TARGET)
        self.assertEqual(digest(self.image.blob), TARGET)
        votes = Counter()
        fixed = {}
        for row in self.report["anchors"]:
            a = row["start"]
            self.assertNotIn(a, self.measured)
            code = self.body(a)
            self.assertEqual(digest(code), row["sha256"])
            for role, (p, kind, d) in row["fields"].items():
                self.assertEqual(target(code, a, p), d)
                self.assertEqual(fixed.setdefault(role, (kind, d)), (kind, d))
                votes[role] += 1
        self.assertEqual(votes, {r: 2 for r in self.report["roles"] if r != "prepare"})
        rel = self.image.relative()
        self.assertEqual(rel[fixed["wallet"][1]], 0x1588750)
        self.assertEqual(self.image.location(fixed["location"][1], rel), ("base/src/wallet.rs", 38, 55))
        self.assertEqual(rel[fixed["vtable"][1]], fixed["failure_drop"][1])
        self.assertEqual(fixed["reject"], (4, 0x44e0810))
        for row in self.report["records"]:
            self.assertEqual([e["role"] for e in row["plan"]], self.report["roles"])
            for e in row["plan"]:
                if e["role"] == "prepare":
                    self.assertEqual(e["predicted"], row["peer"]["predicted"])
                else:
                    self.assertEqual(fixed[e["role"]], (e["kind"], e["predicted"]))

    def test_helper_ambiguity_and_jump_tables(self):
        peers = self.report["helpers"]
        self.assertEqual((len(peers), len({r["child"] for r in peers}), len({r["table"] for r in peers})),
                         (21, 21, 21))
        helpers = {r["start"] for r in peers}
        observed = {r["plan"][1]["observed"] for r in self.report["records"]}
        self.assertEqual(helpers-observed, {0x46e2460})
        self.assertEqual(target(self.body(0x3d37d70), 0x3d37d70, 83), 0x46e2460)
        section = self.image.named[".rodata"]
        for r in peers:
            a, table = r["start"], r["table"]
            code = bytearray(self.body(a))
            self.assertEqual(len(code), 564)
            self.assertEqual(digest(code), r["sha256"])
            self.assertEqual(digest(self.body(r["child"])), r["child_sha256"])
            off = table-section["address"]+section["offset"]
            offsets = struct.unpack_from("<6i", self.image.blob, off)
            self.assertEqual([table+x-a for x in offsets], [130, 232, 202, 217, 187, 405])
            self.assertEqual(len(self.report["preparation_edges"]), 22)
            for p, _, d in self.report["preparation_edges"]:
                expected = {23: r["child"], 117: table}.get(p, d)
                self.assertEqual(target(code, a, p), expected)
                code[p:p+4] = bytes(4)
            self.assertEqual(digest(code), "b43380b9bd79d3c5e34dc74dd2211b3438ba9341b32dc552761712f57854eda9")

    def test_preparation_is_predicted_by_a_different_caller(self):
        # Pair by the next aligned FDE first. The tested rel32 must play
        # no part in the choice, including for repeated record layouts.
        rel = self.image.relative()
        helpers = {r["start"] for r in self.report["helpers"]}
        peers = set()
        wrong_helpers = 0
        for row in self.report["records"]:
            a, peer = row["start"], row["peer"]
            b = (self.ends[a]+15) & ~15
            self.assertNotIn(b, self.measured | peers)
            peers.add(b)
            self.assertEqual((peer["start"], peer["end"]), (b, self.ends[b]))
            self.assertEqual(rel[peer["wallet_slot"]], a)
            self.assertEqual(rel[peer["partner_slot"]], b)
            code = self.body(b)
            self.assertEqual(digest(code), peer["sha256"])
            extra = len(code)-311
            self.assertIn(extra, (0, 6))
            self.assertEqual(code[46+extra:50+extra], bytes.fromhex("668938c3"))
            self.assertEqual(rel[target(code, b, 122+extra)], 0x1536a90)
            p = 72+extra
            self.assertEqual((code[p-1], peer["offset"]), (0xe8, p))
            selected = target(code, b, p)
            self.assertIn(selected, helpers)
            self.assertEqual(peer["predicted"], selected)
            raw = self.body(a)
            self.assertEqual(raw[17:22+extra//2], code[7:12+extra//2])
            self.assertEqual(raw[32+extra//2:36+extra//2], code[22+extra//2:26+extra//2])
            f = row["plan"][1]
            self.assertEqual((f["role"], f["offset"], f["observed"]), ("prepare", p+29, selected))
            partial = bytearray(raw)
            partial[p+29:p+33] = bytes(4)
            field = [dict(offset=p+29, kind=4, addend=-4)]
            self.assertEqual(compare(partial, raw, field), row["partial"])
            for other in helpers-{selected}:
                changed = bytearray(raw)
                struct.pack_into("<i", changed, p+29, other-a-p-33)
                self.assertTrue(compare(changed, raw, field)["relocation_qualified"])
                self.assertFalse(compare(changed, raw, [])["relocation_qualified"])
                self.assertNotEqual(target(changed, a, p+29), selected)
                wrong_helpers += 1
        self.assertEqual((len(peers), wrong_helpers), (20, 400))

    def test_ordered_checks_and_placements(self):
        report = self.report
        db = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        live = {w["id"]: w for w in db["windows"]}
        for name in ("comparison.json", "placed.bin", "unlinked.bin"):
            self.assertEqual(db["evidence_sha256"][str(PACKET/name)], digest((ROOT/PACKET/name).read_bytes()))
        original = (ROOT / PACKET / "unlinked.bin").read_bytes()
        linked = (ROOT / PACKET / "placed.bin").read_bytes()
        self.assertEqual(len(report["variants"]), 26)
        self.assertEqual(len(self.measured), 20)
        self.assertEqual(Counter(r["end"]-r["start"] for r in report["records"]), {237: 18, 243: 2})
        self.assertEqual(len({r["symbol"] for r in report["records"]}), 13)
        counts = Counter()
        for i, r in enumerate(report["records"]):
            a, o = r["start"], r["source_offset"]
            raw = self.body(a)
            n = len(raw)
            self.assertEqual(r["end"], self.ends[a])
            self.assertEqual(digest(raw), r["target_body_sha256"])
            orders = [symbol for symbol, trial in r["alternatives"] if trial["relocation_qualified"]]
            self.assertEqual(orders, [r["symbol"]])
            mode, number, marker = r["symbol"].split("_")
            self.assertEqual(mode == "borrow", a == 0x442cdc0)
            self.assertEqual(raw[13:19], bytes.fromhex("66b893003a56" if n == 237 else "66b893003a96"))
            width = 1 if n == 237 else 4
            self.assertEqual(int.from_bytes(raw[19:19+width], "little"), int(marker))
            shift = width-1
            self.assertEqual(raw[22+shift:30+shift], bytes.fromhex("66b81500f6411801"))
            displacement = int(number).to_bytes(width, "little")
            tag = bytes.fromhex("66b86000")
            if mode == "copy":
                load = bytes.fromhex("488b56" if width == 1 else "488b96")
                comparison = load + displacement + tag + bytes.fromhex("48395110")
            else:
                comparison = bytes.fromhex("488b5110") + tag + bytes.fromhex("483b96") + displacement
            self.assertEqual(raw[32+shift:44+2*shift], comparison)
            self.assertEqual(raw[46+2*shift:54+2*shift], bytes.fromhex("66b8900048833900"))
            for p, branch in [(20+shift, 0x75), (30+shift, 0x75), (44+2*shift, 0x75), (54+2*shift, 0x74)]:
                self.assertEqual(raw[p], branch)
                bad = bytearray(raw)
                bad[p] ^= 1
                self.assertFalse(compare(linked[o:o+n], bad, r["relocations"])["relocation_qualified"])
            self.assertEqual(o, counts["bytes"])
            source, placed = original[o:o+n], linked[o:o+n]
            self.assertEqual(digest(source), r["compiler_sha256"])
            self.assertEqual(digest(placed), r["source_body_sha256"])
            rebuilt = bytearray(source)
            specs = report["variants"][r["symbol"]]["relocations"]
            self.assertEqual(compare(source, raw, specs), r["unlinked"])
            for spec, e in zip(specs, r["plan"], strict=True):
                p = e["offset"]
                self.assertEqual(spec, dict(kind=e["kind"], offset=p, addend=-4))
                self.assertEqual(source[p:p+4], bytes(4))
                self.assertEqual(target(raw, a, p), e["observed"])
                struct.pack_into("<i", rebuilt, p, e["predicted"]-a-p-4)
                corrupt = bytearray(placed)
                corrupt[p] ^= 1
                self.assertFalse(compare(corrupt, raw, r["relocations"])["relocation_qualified"])
                counts["placed"] += 1
            self.assertEqual(rebuilt, placed)
            self.assertEqual(compare(placed, raw, r["relocations"]), r["comparison"])
            w = live[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"]), (a, a+n, "foundation"))
            self.assertNotIn("dependency", w)
            self.assertEqual(w["source"], dict(path=str(PACKET/"placed.bin"), encoding="binary",
                                               offset=o, length=n, body_sha256=digest(placed)))
            self.assertNotIn("relocations", w)
            self.assertEqual(r["relocations"], [])
            self.assertEqual(raw, placed)
            counts.update(bytes=n, before=r["unlinked"]["raw_equal_bytes"], partial=r["partial"]["raw_equal_bytes"],
                          after=r["comparison"]["raw_equal_bytes"], exact=1)
        self.assertEqual(counts, dict(bytes=4752, before=3984, partial=4692, after=4752, placed=200, exact=20))
        self.assertEqual(len(linked), len(original))
        self.assertEqual(len(linked), counts["bytes"])


if __name__ == "__main__":
    unittest.main()
