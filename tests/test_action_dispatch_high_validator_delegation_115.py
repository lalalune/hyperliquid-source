"""RE-010 #3924. Timed validator delegation controls for node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import shutil
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-high-validator-delegation"


class ValidatorDelegation(unittest.TestCase):
    def test_registration(self):
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        # The exchange copy is already counted. Compare only the target digest.
        rows = json.loads((ROOT / "research/byte-windows/exact-copies.json").read_text(encoding='utf-8'))["windows"]
        row, = [w for w in rows if w["start"] == 0x55FBB50]
        self.assertEqual(row["end"], 0x55FBC6D)
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        for name, digest in record["source_sha256"].items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(record["linked"]["body"], body.hex())
        self.assertEqual(hashlib.sha256(body).hexdigest(), record["source_body_sha256"])
        self.assertEqual(record["target_sha256"], row["target_body_sha256"])
        self.assertEqual(record["differing_offsets"], [59, 60, 61, 167, 168, 169])

    @unittest.skipUnless(importlib.util.find_spec("elftools") and
                         (ROOT / "artifacts/node/115/hl-node").exists(), "requires ELF inputs")
    def test_calls(self):
        spec = importlib.util.spec_from_file_location("validator_delegation", PACKET / "verify.py")
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        link = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["linked"]
        node = check.target()
        self.assertEqual(check.compare(link, node), [59, 60, 61, 167, 168, 169])
        self.assertEqual(check.controls(link, node), 285)
        for i in range(2):
            for field in ["kind", "width", "offset", "addend", "symbol_value"]:
                fields = [r.copy() for r in link["fields"]]
                fields[i][field] += 1
                with self.subTest(edge=i, field=field), self.assertRaises(ValueError):
                    check.compare(dict(link, fields=fields), node)
            bad = bytearray.fromhex(link["body"])
            bad[link["fields"][i]["offset"]] ^= 1
            with self.assertRaises(ValueError):
                check.compare(dict(link, body=bad.hex()), node)
        with check.NODE.open("rb") as stream:
            elf = check.ELFFile(stream)
            with self.assertRaisesRegex(ValueError, "RELATIVE"):
                check.util.check_got(elf, check.SLOT, check.SUBMIT + 1)

    def test_address_taken_control_and_rebuild(self):
        if not (shutil.which("rustup") and shutil.which("readelf") and importlib.util.find_spec("elftools")):
            self.skipTest("requires rustup, binutils and pyelftools")
        if subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "rustc"],
                          capture_output=True).returncode:
            self.skipTest("requires installed rustc 1.95.0")
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("requires node #115")
        subprocess.run([sys.executable, PACKET / "verify.py"], cwd=ROOT, check=True)
