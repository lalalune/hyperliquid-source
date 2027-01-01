#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_miss_caller_6site_twowalk.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/null counts, non-tiling or re-spelled objdump lines, a
flipped raw-byte hex exhibit, symlinked paths, bool/float/
subclass range bounds, a bytearray image), and the merged
check() and toff() guards are preserved.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-6site-twowalk")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_miss_caller_6site_twowalk",
        ROOT / "tools" / "node115_lu_miss_caller_6site_twowalk.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


def synthetic_elf(eh_frame=b""):
    """Minimal ELF64 with .text/.eh_frame/.rela.dyn/.shstrtab."""
    text = bytes(0x200)
    shstr = b"\0.text\0.eh_frame\0.rela.dyn\0.shstrtab\0"
    text_off, text_addr = 0x1000, 0x2000
    eh_off = text_off + len(text)
    rela_off = eh_off + len(eh_frame)
    shstr_off = rela_off
    shoff = shstr_off + len(shstr)
    shoff += (-shoff) % 8
    hdr = bytearray(64)
    hdr[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HI", hdr, 18, 62, 1)
    struct.pack_into("<Q", hdr, 0x28, shoff)
    struct.pack_into("<HHH", hdr, 0x3A, 64, 5, 4)

    def name_off(name):
        return shstr.index(name.encode())

    sections = [
        (0, 0, 0, 0, 0, 0),
        (name_off(".text"), 1, text_addr, text_off, len(text), 0),
        (name_off(".eh_frame"), 1, 0x3000, eh_off, len(eh_frame), 0),
        (name_off(".rela.dyn"), 4, 0x4000, rela_off, 0, 24),
        (name_off(".shstrtab"), 3, 0, shstr_off, len(shstr), 0),
    ]
    blob = bytearray(shoff + 64 * len(sections))
    blob[:64] = hdr
    blob[text_off:text_off + len(text)] = text
    blob[eh_off:eh_off + len(eh_frame)] = eh_frame
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    for i, (nm, typ, addr, off, size, entsize) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + 64 * i,
                         nm, typ, 0, addr, off, size, 0, 0, 1, entsize)
    return bytes(blob)


def synthetic_eh_frame():
    # CIE: version 1, "zR", code align 1, data align -8, return
    # register 16, augmentation length 1, FDE encoding 0x1b.
    cie_body = b"\x01zR\x00\x01\x78\x10\x01\x1b"
    cie_body += b"\x00" * (-len(cie_body) % 8)
    cie = struct.pack("<II", len(cie_body) + 4, 0) + cie_body
    # FDE for 0x63ccd60..0x63cd907; CIE_id is relative to its field.
    fde_at = len(cie)
    field_va = 0x3000 + fde_at + 8
    fde_body = struct.pack("<iI", ins.START - field_va,
                           ins.END - ins.START) + b"\x00" * 8
    fde = struct.pack("<II", len(fde_body) + 4, fde_at + 4) + fde_body
    return cie + fde + b"\x00" * 8


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        rec, hexb, lines = ins._check_packet(PACKET)
        self.assertEqual(len(hexb), 2983)
        self.assertEqual(rec["census"]["strict"], 613)
        self.assertEqual(rec["census"]["calls"], 31)
        self.assertEqual(rec["census"]["jumps"], 87)
        self.assertEqual(rec["window"]["bytes"], 2983)
        self.assertEqual(rec["scan"]["reversed_operand_compares"], 8)
        rows = ins._exhibit_tuples(lines, ins.START, ins.END, hexb)
        self.assertEqual(len(rows), 613)
        self.assertEqual(
            sum(1 for line in lines if ins._CONT_RE.match(line)), 11)
        strict = ins.strict_lines("\n".join(lines) + "\n")
        self.assertEqual(len(strict), 613)
        self.assertEqual(ins.addr_of(strict[0]), ins.START)
        self.assertEqual(ins.mnemonic_of(strict[0]), "endbr64")
        self.assertEqual(ins.operands_of(strict[0]), "")
        self.assertEqual(ins.mnemonic_of(strict[1]), "push")
        self.assertEqual(ins.operands_of(strict[1]), "%r15")
        calls = [l for l in strict if ins.mnemonic_of(l) == "call"]
        self.assertEqual(len(calls), 31)
        self.assertEqual(ins._check_manifest(PACKET), 6)
        mine, skipped = [], []
        ins.collect_ranges(rec, mine, skipped)
        self.assertEqual(skipped, [])
        self.assertIn((ins.START, ins.END), mine)

    def test_merged_check_and_toff_guards(self):
        for condition in (1, 0, "false", "", None, [1]):
            with self.assertRaisesRegex(
                    TypeError, "exact str label and bool condition"):
                ins.check("checked fact", condition)
        for name in (123, None, b"x"):
            with self.assertRaisesRegex(
                    TypeError, "exact str label and bool condition"):
                ins.check(name, True)
        with self.assertRaisesRegex(TypeError, "exact str detail"):
            ins.check("checked fact", True, 123)
        ins.check("checked fact", True)
        self.assertEqual(ins.toff(0x63CCD60), 0x63CCD60 - 0x1000)
        for bad in (True, 2983.0, "0x63ccd60", None):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins.toff(bad)
        with self.assertRaisesRegex(ValueError, "below .text base"):
            ins.toff(0x800)

    def test_range_exact_controls(self):
        self.assertEqual(ins.parse_range("0x1000..0x2000"),
                         (0x1000, 0x2000))
        self.assertEqual(ins.parse_range("0x1000..0x1010 (16 bytes)"),
                         (0x1000, 0x1010))
        self.assertEqual(ins.parse_range([0x1000, 0x2000]),
                         (0x1000, 0x2000))
        self.assertEqual(ins.parse_range(["0x1000", "0x2000"]),
                         (0x1000, 0x2000))
        self.assertEqual(ins.parse_int(0x63CCD60), 0x63CCD60)
        self.assertEqual(ins.parse_int("0x63ccd60"), 0x63CCD60)

        class StrSub(str):
            pass

        class ListSub(list):
            pass

        for bad in ("0x2000..0x1000", "0x1000..0x1000",
                    "-0x1000..0x2000", "0x1_000..0x2000",
                    "1000..2000", "0x1000..0x2000..0x3000",
                    "garbage..more", "0x1000..0x1010 (15 bytes)",
                    StrSub("0x1000..0x2000"), ListSub([0x1000, 0x2000]),
                    (0x1000, 0x2000), [True, 0x2000], [4096.9, 8192],
                    [-1, 0x2000], [None, 0x2000], None, 0x1000,
                    {"range": "0x1000..0x2000"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_range(bad)
        out, skipped = [], []
        ins.collect_ranges({"exhibits": [{"range": "garbage..more"},
                                         {"range": "0x2000..0x1000"},
                                         {"range": "0x1000..0x2000"}]},
                           out, skipped)
        self.assertEqual(out, [(0x1000, 0x2000)])
        self.assertEqual(skipped, [("range", "bad-range"),
                                   ("range", "bad-range")])
        out, skipped = [], []
        ins.collect_ranges({"exhibits": [{"start": True, "end": 0x2000}]},
                           out, skipped)
        self.assertEqual(out, [])
        self.assertEqual(skipped, [("start", "end")])

    def test_records_tamper_refused(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(rec, ins.EXPECTED_RECORDS)
        for bad in (b'{"a": 1, "a": 2}', b'{"a": NaN}',
                    b'{"a": Infinity}', b'{"a": 2983.0}',
                    b'{"a": null}', b'{"a": 1} trailing'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._read_records(bad)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            tampered = json.loads(raw)
            tampered["scan"]["reversed_operand_compares"] = 7
            (packet / "records.json").write_text(json.dumps(tampered, sort_keys=True))
            with self.assertRaisesRegex(ValueError, "not exact"):
                ins._check_packet(packet)
            tampered = json.loads(raw)
            tampered["window"]["bytes"] = True
            (packet / "records.json").write_text(json.dumps(tampered, sort_keys=True))
            with self.assertRaisesRegex(ValueError, "exact dict/list"):
                ins._check_packet(packet)

    def test_exhibit_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            hex_path = packet / (ins.NAME + ".hex")
            flipped = bytearray(hex_path.read_bytes())
            flipped[10] ^= 0xFF
            hex_path.write_bytes(bytes(flipped))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            shutil.copytree(PACKET, packet, dirs_exist_ok=True)
            obj_path = packet / (ins.NAME + ".objdump.txt")
            lines = obj_path.read_text().splitlines()
            del lines[100]
            obj_path.write_text("\n".join(lines) + "\n")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            shutil.copytree(PACKET, packet, dirs_exist_ok=True)
            text = obj_path.read_text().replace(" 63ccd60:", " 63CCD60:", 1)
            obj_path.write_text(text)
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with self.assertRaises(ValueError):
            ins.strict_lines("garbage line\n")
        with self.assertRaises(ValueError):
            ins.addr_of(" 63ccd60:\tf3 0f 1e fg\tendbr64")
        self.assertEqual(ins.canon("%r12d"), "r12")
        self.assertIsNone(ins.canon(None))
        with self.assertRaises(ValueError):
            ins.canon(123)

    def test_manifest_and_symlink_refused(self):
        entries = ins._manifest_entries(
            (PACKET / "MANIFEST.sha256").read_text())
        self.assertEqual([name for _h, name in entries],
                         ins.MANIFEST_NAMES)
        for bad in ("0" * 64 + " *README.md\n",
                    "A" * 64 + "  README.md\n",
                    "0" * 64 + "  ../README.md\n",
                    "0" * 64 + "  README.md"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            os.remove(packet / "records.json")
            os.symlink(PACKET / "records.json", packet / "records.json")
            with self.assertRaisesRegex(ValueError, "symlink"):
                ins._check_packet(packet)
            with self.assertRaisesRegex(ValueError, "symlink"):
                ins._check_manifest(packet)

    def test_elf_and_eh_frame_synthetic(self):
        elf = synthetic_elf(synthetic_eh_frame())
        secs = ins.sections(elf)
        self.assertEqual(secs[".text"][3], 0x2000)
        self.assertEqual(secs[".text"][4], 0x1000)
        self.assertEqual(ins.parse_eh_frame(elf),
                         [(ins.START, ins.END)])
        self.assertEqual(ins.parse_eh_frame(synthetic_elf()), [])
        for bad in (bytearray(elf), memoryview(elf), elf[:40],
                    b"\x7fELF" + bytes(60)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    ins.sections(bad)
        truncated = synthetic_eh_frame() + b"\x01" * 8
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(synthetic_elf(truncated))

    def test_leb_exact(self):
        self.assertEqual(ins.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(ins.sleb(b"\x78", 0), (-8, 1))
        for fn, bad in ((ins.uleb, b"\x80"), (ins.uleb, b"\x81\x00"),
                        (ins.sleb, b"\xff\x7f")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    fn(bad, 0)
        with self.assertRaises(ValueError):
            ins.uleb(bytearray(b"\x01"), 0)
        with self.assertRaises(ValueError):
            ins.uleb(b"\x01", True)

    def test_main_fails_closed_without_binary(self):
        if os.path.exists(ins.BIN):
            self.skipTest("binary present")
        self.assertEqual(ins.main(), 1)


if __name__ == "__main__":
    unittest.main()
