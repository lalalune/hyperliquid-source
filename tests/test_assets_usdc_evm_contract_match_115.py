"""Offline verification of RE-004 node #115 USDC EVM-contract setter twins (0x55c86c0, 0x55c8120, 0x2c552f0)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-004-node115-usdc-evm-contract-match"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index

ROWS = (
    ("node115-fp-orderbook-p03-usdc-evm-contract-55c86c0", 0x55C86C0, 0x55C8C5F, 0, 1341, True),
    ("node115-re004-usdc-evm-contract-55c8120", 0x55C8120, 0x55C86BF, 1439, 1341, False),
    ("node115-re004-usdc-evm-contract-2c552f0", 0x2C552F0, 0x2C5588F, 1439, 1331, False),
)


class UsdcEvmContractMatch115(unittest.TestCase):
    def test_three_twins_registry_and_manifest(self):
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(), NODE_SHA256)
        text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]

        records = json.loads((PACKET / "records.json").read_text())
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(records["target_sha256"], NODE_SHA256)
        self.assertEqual(records["bodies_sha256"], hashlib.sha256(bodies).hexdigest())
        self.assertEqual(len(bodies), 2878)
        self.assertEqual(len(records["models"]), 3)

        # Offline harness hygiene: no registry+, #![forbid(unsafe_code)], no inline asm
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        for rel in ("harness/l1/src/lib.rs", "harness/bin/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET / rel).read_text())
        for rs in (PACKET / "harness").rglob("*.rs"):
            txt = rs.read_text()
            self.assertNotIn("asm!(", txt)
            self.assertNotIn("global_asm!(", txt)

        # MANIFEST.sha256 covers 100% of packet files
        manifest_rows = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest)
                manifest_rows[rel] = digest
        actual = {
            p.relative_to(PACKET).as_posix()
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(set(manifest_rows), actual)

        # Check all 3 models against #115 and registry
        index = json.loads((REPO / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/re-004-usdc-evm-contract-twins-115.json", index["shards"])
        reg = byte_progress.load_registry(REPO)
        windows = {w["id"]: w for w in reg["windows"]}

        for rec, (wid, start, end, boff, want_raw, has_prior) in zip(records["models"], ROWS):
            size = end - start
            self.assertEqual(size, 1439)
            self.assertEqual((rec["id"], int(rec["address"], 16), int(rec["end"], 16)), (wid, start, end))
            self.assertEqual(rec["source_offset"], boff)
            self.assertEqual(rec["unwind"]["verdict"], "equal")
            self.assertEqual(len(rec["fields"]), 28)

            nat = node[text["offset"] + start - text["address"]:][:size]
            body = bodies[boff:boff + size]
            self.assertEqual(hashlib.sha256(nat).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])

            cmp_res = byte_progress.compare(body, nat, rec["fields"])
            self.assertTrue(cmp_res["relocation_qualified"])
            self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])
            self.assertEqual(cmp_res["bytes"], 1439)
            self.assertEqual(cmp_res["relocation_bytes"], 112)
            self.assertEqual(cmp_res["non_relocation_bytes"], 1327)
            self.assertEqual(cmp_res["equal_non_relocation_bytes"], 1327)
            self.assertEqual(cmp_res["raw_equal_bytes"], want_raw)

            # Registry binding and zero overlaps
            w = windows[wid]
            self.assertEqual((w["target"], w["component"], w["start"], w["end"]), ("node115", "assets", start, end))
            self.assertNotIn("comparison_mode", w)
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(
                (w["source"]["path"], w["source"]["offset"], w["source"]["length"], w["source"]["body_sha256"]),
                (
                    "research/work-items/RE-004-node115-usdc-evm-contract-match/bodies.bin",
                    boff,
                    size,
                    rec["source_body_sha256"],
                ),
            )
            hits = [i for i, x in windows.items() if x.get("target") == "node115" and x["start"] < end and x["end"] > start]
            self.assertEqual(hits, [wid])
            if has_prior:
                pc = w["prior_candidate"]
                self.assertEqual(pc["comparison_mode"], "extent-mismatch")
                self.assertEqual(pc["source"]["length"], 1450)
                self.assertEqual(
                    pc["source"]["body_sha256"],
                    "c63902e70ebe4ba8f878ce73b6a537f511edc8737542a14dbb46fbddaafdb5ea",
                )

        # Negative / corruption controls
        m0 = records["models"][0]
        m1 = records["models"][1]
        nat0 = node[text["offset"] + 0x55C86C0 - text["address"]:][:1439]
        nat1 = node[text["offset"] + 0x55C8120 - text["address"]:][:1439]
        b0 = bodies[0:1439]
        b1 = bodies[1439:2878]

        # 1. Single-byte non-reloc bit flips (start, middle, end)
        masked = {f["offset"] + k for f in m0["fields"] for k in range(4)}
        free = [i for i in range(1439) if i not in masked]
        for idx in (free[0], free[len(free) // 2], free[-1]):
            bad = bytearray(b0)
            bad[idx] ^= 1
            res = byte_progress.compare(bytes(bad), nat0, m0["fields"])
            self.assertFalse(res["relocation_qualified"])
            self.assertEqual(res["non_relocation_difference_offsets"], [idx])

        # 2. Extent truncation / extension rejected
        with self.assertRaises(ValueError):
            byte_progress.compare(b0[:-1], nat0, m0["fields"])
        with self.assertRaises(ValueError):
            byte_progress.compare(b0 + b"\x90", nat0, m0["fields"])

        # 3. Dropped relocation field rejected
        res_drop = byte_progress.compare(b0, nat0, m0["fields"][1:])
        self.assertFalse(res_drop["relocation_qualified"])

        # 4. Cross-layout mismatch rejected (Exch vs 0x55c8120 and ExchCompact vs 0x55c86c0)
        res_cross_a = byte_progress.compare(b0, nat1, m1["fields"])
        res_cross_b = byte_progress.compare(b1, nat0, m0["fields"])
        self.assertFalse(res_cross_a["relocation_qualified"])
        self.assertFalse(res_cross_b["relocation_qualified"])
        self.assertEqual(len(res_cross_a["non_relocation_difference_offsets"]), 30)
        self.assertEqual(len(res_cross_b["non_relocation_difference_offsets"]), 30)

        # 5. assets.gates.identity stays false
        progress = json.loads((REPO / "research/progress.json").read_text())
        self.assertFalse(progress["components"]["assets"]["gates"]["identity"])


if __name__ == "__main__":
    unittest.main()
