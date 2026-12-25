"""Recheck the ethers-signers wallet error drop-glue windows of node #115 from the committed bodies."""
import hashlib, json, struct, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-i3922-ethers-wallet-error-drops"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents


def sha(b): return hashlib.sha256(b).hexdigest()


class EthersWalletErrorDrops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.doc = json.loads((HERE / "windows.json").read_text())
        cls.blob = (HERE / "bodies.bin").read_bytes()
        t = next(s for s in sections(cls.elf) if s["name"] == ".text")
        cls.shift = t["offset"] - t["address"]
        cls.fde = {f["start"]: f["end"] for f in fde_extents(cls.elf)[1] if f["section"] == ".text"}
        cls.reg = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["id"].startswith("node115-i3922-walleterr-drop-")}

    def pair(self, r):
        n = r["end"] - r["start"]
        return self.blob[r["source_offset"]:r["source_offset"] + n], self.elf[r["start"] + self.shift:r["end"] + self.shift]

    def test_windows(self):
        self.assertEqual(sha(self.elf), self.doc["target_sha256"])
        self.assertEqual(len(self.doc["records"]), self.doc["summary"]["windows"])
        for r in self.doc["records"]:
            src, tgt = self.pair(r); c = compare(src, tgt, r["relocations"])
            self.assertEqual(self.fde[r["start"]], r["end"])
            self.assertEqual((sha(src), sha(tgt)), (r["source_body_sha256"], r["target_body_sha256"]))
            self.assertTrue(c["relocation_qualified"]); self.assertEqual(c["raw_equal_bytes"], r["raw_equal_bytes"])
            self.assertEqual(self.reg[r["start"]]["target_body_sha256"], r["target_body_sha256"])

    def test_direct_callees_are_functions(self):
        for r in self.doc["records"]:
            _, tgt = self.pair(r); d = {x[0]: x for x in r["resolution"]}
            for x in r["relocations"]:
                v = r["start"] + x["offset"] - x["addend"] + struct.unpack_from("<i", tgt, x["offset"])[0]
                self.assertEqual(hex(v), d[x["offset"]][3])
                if x["kind"] == 4 and d[x["offset"]][2].startswith("callee "): self.assertTrue(v in self.fde, hex(v))

    def test_no_callee_differs(self):
        self.assertEqual(self.doc["summary"]["windows"], 2)
        for r in self.doc["records"]:
            self.assertEqual(r["callees_that_differ"], 0)
            self.assertIn("drop_in_place", r["type"])

    def test_flipped_byte_is_rejected(self):
        for r in self.doc["records"]:
            src, tgt = self.pair(r); used = {x["offset"] + k for x in r["relocations"] for k in range(-3, 4)}
            i = next(k for k in range(len(src)) if k not in used); bad = bytearray(src); bad[i] ^= 1
            self.assertFalse(compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"])


    def test_bip32_drop_is_the_wallet_error_callee(self):
        r = {x["start"]: x for x in self.doc["records"]}
        self.assertEqual(sorted(r), [0x158a690, 0x158bca0])
        self.assertIn("callee core::ptr::drop_in_place<coins_bip32::Bip32Error>", [x[2] for x in r[0x158bca0]["resolution"]])


if __name__ == "__main__": unittest.main()
