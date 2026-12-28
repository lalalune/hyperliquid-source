"""RE-011 #3922. Offline tests for receipt handler reconstruction and positional semantics."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
ITEM = BASE / "research/work-items/RE-011-i3922-receipt-handlers"
SHARD = BASE / "research/byte-windows/evm-rpc-3922-dec24.json"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ReceiptHandlers(unittest.TestCase):
    def test_manifest(self):
        listed = set()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-receipt-handlers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'api.rs', 'build.py', 'check.py', 'evm_rpc/src/evm_rpc.rs', 'evm_rpc/src/evm_store.rs', 'integration.log', 'offline.log', 'receipt.rs', 'records.json', 'trace.py', 'vectors.jsonl'])
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ")
            listed.add(name)
            self.assertEqual(
                hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), expected, name
            )
        self.assertTrue(
            {
                "records.json",
                "vectors.jsonl",
                "trace.py",
                "check.py",
                "build.py",
                "api.rs",
                "receipt.rs",
                "evm_rpc/src/evm_rpc.rs",
                "evm_rpc/src/evm_store.rs",
                "offline.log",
            }
            <= listed
        )

    def test_coverage(self):
        proof = json.loads((ITEM / "records.json").read_bytes())
        self.assertEqual(proof["target_sha256"], SHA)
        windows = sorted(
            (w for w in json.loads(SHARD.read_bytes())["windows"] if w["start"] in (0x2A238E0, 0x2A26D40)),
            key=lambda w: w["start"],
        )
        extents = [
            (0x2A238E0, 0x2A2487F, 3744, 3743, 64, 35, 217),
            (0x2A26D40, 0x2A28300, 5134, 5132, 109, 59, 357),
        ]
        offset = 0
        mappings = set()
        for w, row, (start, end, raw, equal, count, sites, lsda) in zip(
            windows, proof["records"], extents, strict=True
        ):
            self.assertEqual(
                (w["start"], w["end"], w["component"], w["target"]),
                (start, end, "evm-rpc", "node115"),
            )
            orig = w
            while orig["source"]["offset"] != 0 and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (orig["start"], orig["end"], orig["target_body_sha256"]))
            code = (BASE / orig["source"]["path"]).read_bytes()
            self.assertEqual(row["source_offset"], offset)
            self.assertEqual(
                (orig["source"]["offset"], orig["source"]["length"]), (0, end - start)
            )
            self.assertEqual(
                orig["source"]["body_sha256"],
                hashlib.sha256(code).hexdigest(),
            )
            offset += end - start
            self.assertEqual(
                (
                    row["start"],
                    row["end"],
                    row["raw_equal_bytes"],
                    row["equal_non_relocation_bytes"],
                ),
                (start, end, raw, equal),
            )
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(len(row["relocations"]), count)
            self.assertEqual(len(row["compiled_frame"]["sites"]), sites)
            self.assertEqual(len(bytes.fromhex(row["compiled_frame"]["lsda"])), lsda)
            for field, target in zip(row["relocations"], row["targets"], strict=True):
                self.assertEqual(field["offset"], target["offset"])
                self.assertEqual(field["width"], 4)
                self.assertIn(field["type"], (2, 4, 9))
                mappings.add((field["symbol"], target["base"]))
        self.assertEqual(9567, offset)
        self.assertEqual(
            (
                len(mappings),
                len({k for k, _ in mappings}),
                len({v for _, v in mappings}),
            ),
            (48, 48, 48),
        )
        self.assertEqual(proof["controls"]["0x2a238e0"]["size"], 3892)
        wrong = proof["controls"]["0x2a26d40"]
        self.assertEqual((wrong["size"], len(wrong["outside_fields"])), (5568, 78))

    def test_vectors(self):
        cases = {
            row["name"]: row
            for row in map(
                json.loads, (ITEM / "vectors.jsonl").read_text().splitlines()
            )
        }
        self.assertEqual(len(cases), 30)

        def calls(name):
            return [e for e in cases[name]["events"] if isinstance(e, dict)]

        (receipt,) = calls("tx-second")
        self.assertEqual(
            (receipt["tx"], receipt["index"], receipt["height"], receipt["gas"]),
            ("0x11", 1, 73, 42000),
        )
        self.assertEqual(receipt["rows"], [21000, 42000, 63000])
        self.assertEqual([c["height"] for c in calls("block-hash")], [99, 99, 99])
        self.assertEqual(cases["tx-max"]["polls"], [["none", 1]])
        self.assertEqual(cases["tx-read-error"]["polls"], [["error", 1]])
        self.assertEqual(cases["block-no-rows"]["polls"], [["list", 1, []]])
        self.assertEqual(cases["block-pending"]["polls"], [["none", 1]])
        for name in [
            "block-short-rows",
            "block-short-envelopes",
            "block-assembly-error",
        ]:
            self.assertEqual([e["index"] for e in calls(name)], [0, 1])
        self.assertEqual(cases["block-assembly-error"]["polls"], [["error", 1]])
        for name in ["tx-await", "block-await"]:
            self.assertEqual(cases[name]["polls"][0], ["pending", 3])
            self.assertEqual(cases[name]["events"].count("store"), 1)
            self.assertEqual(cases[name]["events"].count(["read", 73]), 2)

    def test_offline_replay(self):
        if not Path("artifacts/node/115/hl-node").is_file():
            self.skipTest("requires the pinned #115 ELF")
        for script, marker in [
            ("check.py", "Rejected 15 corruption controls."),
            ("trace.py", "9 FDEs checked, 4 controls."),
        ]:
            out = subprocess.check_output(
                [sys.executable, "-B", ITEM / script], text=True
            )
            self.assertIn(SHA, out)
            self.assertIn(marker, out)


if __name__ == "__main__":
    unittest.main()
