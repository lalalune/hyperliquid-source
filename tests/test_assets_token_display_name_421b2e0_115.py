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
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


class RelocationFieldWidthTest(unittest.TestCase):
    """parse_obj_funcs must record each kind's real field width, not 4."""

    def test_widths_by_kind(self):
        # Minimal ELF64 relocatable: .text (16 B function), .symtab/.strtab,
        # .rela.text with R_X86_64_64 (1), R_X86_64_8 (14), GOTPCREL (9).
        shstr = b"\0.text\0.symtab\0.strtab\0.rela.text\0.shstrtab\0"
        name_at = {n: shstr.index(n.encode()) for n in
                   (".text", ".symtab", ".strtab", ".rela.text", ".shstrtab")}
        strtab = b"\0func\0"
        text = bytes(16)
        symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
            "<IBBHQQ", 1, 2, 0, 1, 0, len(text))
        rela = b"".join(
            struct.pack("<QQq", off, kind, -4)
            for off, kind in ((0, 1), (8, 14), (12, 9))
        )
        blobs = [b"", text, symtab, strtab, rela, shstr]
        offsets, pos = [], 64
        for blob in blobs:
            offsets.append(pos)
            pos += len(blob)
        # (name, type, flags, addr, offset, size, link, info, align, entsize)
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (name_at[".text"], 1, 6, 0, offsets[1], len(text), 0, 0, 16, 0),
            (name_at[".symtab"], 2, 0, 0, offsets[2], len(symtab), 3, 1, 8, 24),
            (name_at[".strtab"], 3, 0, 0, offsets[3], len(strtab), 0, 0, 1, 0),
            (name_at[".rela.text"], 4, 0, 0, offsets[4], len(rela), 2, 1, 8, 24),
            (name_at[".shstrtab"], 3, 0, 0, offsets[5], len(shstr), 0, 0, 1, 0),
        ]
        header = bytearray(64)
        header[:4] = b"\x7fELF"
        struct.pack_into("<Q", header, 40, pos)          # e_shoff
        struct.pack_into("<HHH", header, 58, 64, len(sections), 5)
        data = bytes(header) + b"".join(blobs) + b"".join(
            struct.pack("<IIQQQQIIQQ", *s) for s in sections)
        with tempfile.TemporaryDirectory() as td:
            obj = Path(td) / "func.o"
            obj.write_bytes(data)
            funcs = load_verifier().parse_obj_funcs(obj)
        self.assertEqual(len(funcs), 1)
        self.assertEqual(
            [(r["kind"], r["width"]) for r in funcs[0]["relocations"]],
            [(1, 8), (14, 1), (9, 4)],
        )


if __name__ == "__main__":
    unittest.main()
