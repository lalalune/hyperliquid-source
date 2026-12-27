"""Replay and controls for RE-002-i11389-reth115-tx-signed-json (reth115 TransactionSigned pretty-JSON writer)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-reth115-tx-signed-json"
sys.path.insert(0, str(ROOT / "tools"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Reth115TxSignedJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = load("reth115_tx_signed_json_115", PACKET / "census.py")
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-reth115-tx-signed-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'jem/Cargo.toml', 'nearmiss.sh', 'offline.log', 'rethp/Cargo.toml', 'rethp/src/lib.rs', 'src/both.rs', 'src/cases.rs', 'src/decode.rs', 'src/encode.rs', 'src/lib.rs', 'src/main.rs', 'src/reth115.rs', 'src/tail.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_replay(self):
        t = self.p.c.verify(self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["shapes"]), (1, 402, 348, 1))
        (r,) = self.doc["records"]
        self.assertEqual((r["start"], r["end"], r["crate"], r["build"], len(r["relocations"])),
                         (0x2336270, 0x2336402, "rethp", "all3", 14))
        self.assertIn("rethp..TransactionSigned", r["symbol"])

    def test_flipped_byte_fails(self):
        r = self.doc["records"][0]
        masked = {f["offset"] + i for f in r["relocations"] for i in range(4)}
        at = next(i for i in range(100, 402) if i not in masked)
        blob = bytearray(self.blob)
        blob[r["source_offset"] + at] ^= 1
        with self.assertRaises(ValueError):
            self.p.c.verify(self.doc, bytes(blob))

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        rows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"].startswith(self.p.c.PREFIX)}
        want = {w["id"]: w for w in self.p.windows(self.doc)}
        self.assertEqual(sorted(rows), sorted(want))
        for k, w in want.items():
            row = {a: b for a, b in rows[k].items() if a != "prior_candidate"}
            self.assertEqual(row, w)
            self.assertEqual((row["component"], row["dependency"]), ("evm", "vendored-crates"))

    def test_call_sites(self):
        import byte_progress
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]

        def dest(site):
            off = site - 0x1419300 + 0x1418300
            self.assertEqual(data[off], 0xE8)
            return site + 5 + int.from_bytes(data[off + 1:off + 5], "little", signed=True)

        self.assertEqual(dest(0x25bb42f), 0x2336270)
        self.assertEqual(dest(0x2527534), 0x2336270)
        self.assertEqual(dest(0x2336346), 0x2334200)
        self.assertEqual(dest(0x23362d8), 0x25b61e0)
        host = [w for w in reg if w["start"] <= 0x25bb42f < w["end"]]
        self.assertEqual([w["id"] for w in host], ["node115-p11-json-25bb280"])

    def test_keys(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(data[0x5ead94:0x5ead94 + 20], b"signaturetransaction")


if __name__ == "__main__":
    unittest.main()
