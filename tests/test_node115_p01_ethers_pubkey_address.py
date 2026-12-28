"""Recheck the node 115 ethers-core public_key_to_address window of RE-002-i11390-p01-ethers-pubkey-address against the captured bytes."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-i11390-p01-ethers-pubkey-address"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents

ELF = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/rust-core-p01-ethers-pubkey-address.json"


class P01EthersPubkeyAddress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ELF.read_bytes()
        cls.secs = [s for s in sections(cls.data) if s["address"] and s["type"] != 8]
        cls.doc = json.loads((HERE / "windows.json").read_text())
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.reg = load_registry(ROOT)
        cls.fdes = {f["start"]: f["end"] for f in fde_extents(cls.data)[1] if f["section"] == ".text"}

    def rd(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.data[o:o + n]
        raise KeyError(hex(va))

    def test_pins(self):
        self.assertEqual(sha256(self.data).hexdigest(), TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        rel = HERE.relative_to(ROOT).as_posix()
        for name in ("windows.json", "bodies.bin"):
            self.assertEqual(self.reg["evidence_sha256"][rel + "/" + name], sha256((HERE / name).read_bytes()).hexdigest())

    def test_windows(self):
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(shard), len(self.doc["records"]))
        for w, r in zip(shard, self.doc["records"]):
            self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
            self.assertEqual(self.fdes.get(w["start"]), w["end"], "complete FDE")
            body = self.blob[w["source"]["offset"]:w["source"]["offset"] + w["source"]["length"]]
            self.assertEqual(sha256(body).hexdigest(), w["source"]["body_sha256"])
            tgt = self.rd(w["start"], w["end"] - w["start"])
            self.assertEqual(sha256(tgt).hexdigest(), w["target_body_sha256"])
            c = compare(body, tgt, r["relocations"])
            self.assertTrue(c["relocation_qualified"])
            self.assertEqual(c["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            bad = [x for x in r["resolution"] if x["outcome"] != "equal"]
            self.assertEqual(len(bad), 1)
            self.assertIn("ToEncodedPoint$LT$k256..Secp256k1$GT$$GT$16to_encoded_point", bad[0]["symbol"])
            self.assertEqual(len(r["relocations"]) - 1, sum(x["outcome"] == "equal" for x in r["resolution"]))
            others = [o for o in self.reg["windows"] if o["target"] == "node115" and o["id"] != w["id"]
                      and o["start"] < w["end"] and w["start"] < o["end"]]
            self.assertEqual(others, [])

    def test_corruption(self):
      for r, w in zip(self.doc["records"], json.loads(SHARD.read_text())["windows"]):
        body = bytearray(self.blob[w["source"]["offset"]:w["source"]["offset"] + w["source"]["length"]])
        tgt = self.rd(w["start"], len(body))
        fields = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + 4)}
        for i in range(len(body)):
            if i in fields:
                continue
            bad = bytearray(body); bad[i] ^= 1
            self.assertFalse(compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], i)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11390-p01-ethers-pubkey-address/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'pack.py', 'windows.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

if __name__ == "__main__":
    unittest.main()
