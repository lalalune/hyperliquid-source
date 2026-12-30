"""RE-004 (#3908): node #115 token display-name resolver (0x421b2e0, 331 B)."""
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-token-display-name-421b2e0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("assets_tokdisp_421b2e0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsTokenDisplayName421b2e0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 331)
        self.assertEqual(res["raw_equal_bytes"], 270)
        self.assertFalse(res["relocation_qualified"])
        self.assertEqual(callers, 61)
        self.assertEqual(rejected, 6)

    def test_honest_claim_and_target_identity(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x421b2e0")
        self.assertEqual(self.doc["target"]["va_end"], "0x421b42b")
        self.assertEqual(self.doc["target"]["bytes"], 331)
        self.assertEqual(self.doc["target"]["fde_index"], 75798)
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertFalse(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(len(self.doc["external_witnesses"]), 11)

    def test_not_already_registered_in_direct_byte_windows(self):
        bw_path = ROOT / "research/byte-windows.json"
        if bw_path.is_file():
            bw = json.loads(bw_path.read_text(encoding="utf-8"))
            for w in bw.get("windows", []):
                if w.get("target") == "node115":
                    self.assertFalse(
                        w["start"] <= 0x421B2E0 < w["end"] or 0x421B2E0 <= w["start"] < 0x421B42B,
                        f"Unexpected overlap with {w.get('id')}",
                    )

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-token-display-name-421b2e0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/spot.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

    def test_only_four_byte_relocation_fields_are_accepted(self):
        def parse(kind):
            strings, text = b"\0func\0", bytes(16)
            symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 2, 0, 1, 0, len(text))
            blobs = [b"", text, symbols, strings, struct.pack("<QQq", 4, kind, -4)]
            # (type, flags, link, info) of the null, .text, .symtab, .strtab and .rela.text sections
            heads = [(0, 0, 0, 0), (1, 6, 0, 0), (2, 0, 3, 1), (3, 0, 0, 0), (4, 0, 2, 1)]
            table, at = b"", 64
            for blob, (stype, flags, link, info) in zip(blobs, heads):
                table += struct.pack("<IIQQQQIIQQ", 0, stype, flags, 0, at, len(blob), link, info, 1, 0)
                at += len(blob)
            header = bytearray(64)
            header[:4] = b"\x7fELF"
            struct.pack_into("<Q", header, 40, at)
            struct.pack_into("<HHH", header, 58, 64, len(blobs), 0)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "f.o"
                path.write_bytes(bytes(header) + b"".join(blobs) + table)
                return self.verifier.parse_obj_funcs(path)

        for kind in (2, 4, 9, 22, 41, 42):
            func, = parse(kind)
            self.assertEqual(func["relocations"], [{"offset": 4, "kind": kind, "addend": -4, "width": 4}])
        for kind in (1, 12, 13, 14, 15, 24):  # 64-, 16- and 8-bit fields
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, f"relocation kind {kind} "):
                parse(kind)


if __name__ == "__main__":
    unittest.main()
