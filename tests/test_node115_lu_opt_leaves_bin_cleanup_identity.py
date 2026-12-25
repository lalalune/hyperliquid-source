#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_opt_leaves_bin_cleanup.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, non-tiling or re-spelled objdump lines, a
flipped raw-byte hex exhibit, symlinked paths, signed/
underscored/reversed/subclass range bounds, cyclic neighbour
records), and the merged check(), va_to_off() and _range_num()
guards are preserved.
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
          / "RE-001-node115-lu-opt-leaves-bin-cleanup")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_opt_leaves_bin_cleanup",
        ROOT / "tools" / "node115_lu_opt_leaves_bin_cleanup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


def synthetic_eh_frame():
    # CIE: version 1, "zR", code align 1, data align -8, return
    # register 16, augmentation length 1, FDE encoding 0x1b.
    cie_body = b"\x01zR\x00\x01\x78\x10\x01\x1b"
    cie_body += b"\x00" * (-len(cie_body) % 8)
    cie = struct.pack("<II", len(cie_body) + 4, 0) + cie_body
    # FDE for opt_hpa; CIE_id is relative to its field,
    # .eh_frame base VA is 0x3000 in synthetic_elf below.
    start, end = ins.EXHIBITS["opt_hpa"][:2]
    fde_at = len(cie)
    field_va = 0x3000 + fde_at + 8
    fde_body = struct.pack("<iI", start - field_va, end - start) \
        + b"\x00" * 8
    fde = struct.pack("<II", len(fde_body) + 4, fde_at + 4) + fde_body
    return cie + fde + b"\x00" * 8


def synthetic_elf(eh_frame=b""):
    """Minimal ELF64 with .text/.eh_frame/.rela.dyn/.rodata/.data."""
    shstr = (b"\0.text\0.eh_frame\0.rela.dyn\0.rodata\0.data\0"
             b".shstrtab\0")
    text_off, text_addr = 0x1000, 0x2000
    eh_off = text_off + 0x200
    rela_off = eh_off + len(eh_frame)
    rodata_off = rela_off
    data_off = rodata_off
    shstr_off = data_off
    shoff = shstr_off + len(shstr)
    shoff += (-shoff) % 8
    hdr = bytearray(64)
    hdr[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HI", hdr, 18, 62, 1)
    struct.pack_into("<Q", hdr, 0x28, shoff)
    struct.pack_into("<HHH", hdr, 0x3A, 64, 7, 6)

    def name_off(name):
        return shstr.index(name.encode())

    sections = [
        (0, 0, 0, 0, 0, 0),
        (name_off(".text"), 1, text_addr, text_off, 0x200, 0),
        (name_off(".eh_frame"), 1, 0x3000, eh_off, len(eh_frame), 0),
        (name_off(".rela.dyn"), 4, 0x4000, rela_off, 0, 24),
        (name_off(".rodata"), 1, rodata_off, rodata_off, 0, 0),
        (name_off(".data"), 1, 0x5000, data_off, 0, 0),
        (name_off(".shstrtab"), 3, 0, shstr_off, len(shstr), 0),
    ]
    blob = bytearray(shoff + 64 * len(sections))
    blob[:64] = hdr
    blob[eh_off:eh_off + len(eh_frame)] = eh_frame
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    for i, (nm, typ, addr, off, size, entsize) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + 64 * i,
                         nm, typ, 0, addr, off, size, 0, 0, 1, entsize)
    return bytes(blob)


def synthetic_phdr_elf():
    """Minimal ELF64 with one PT_LOAD segment 0x2000..0x3000."""
    blob = bytearray(0x2000)
    blob[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", blob, 0x20, 64)          # e_phoff
    struct.pack_into("<HH", blob, 0x36, 56, 1)      # entsize, num
    struct.pack_into("<IIQQQQQQ", blob, 64,
                     1, 5, 0x1000, 0x2000, 0x2000, 0x1000, 0x1000, 0x1000)
    return bytes(blob)


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        rec, exhibits = ins._check_packet(PACKET)
        self.assertEqual(rec["packet_number"], 263)
        self.assertEqual(rec["total_claimed_bytes"], 1759)
        self.assertEqual(rec["total_strict_instructions"], 459)
        self.assertEqual(rec["leaves_remaining_after"], 161)
        self.assertEqual([leaf["leaf"] for leaf in rec["leaves"]],
                         ["opt/abort_conf", "opt/cache_oblivious",
                          "opt/trust_madvise", "opt/confirm_conf",
                          "opt/hpa"])
        self.assertEqual(
            sum(len(v) for v in
                rec["survey"]["bin_table_init"]["callers"].values()),
            108)
        total_b = total_s = 0
        for name in ins.EXHIBIT_NAMES:
            start, end, strict, sha, cont = ins.EXHIBITS[name]
            raw, lines = exhibits[name]
            self.assertEqual(len(raw), end - start, name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, name)
            self.assertEqual(ins.strict_count(lines), strict, name)
            self.assertEqual(
                sum(1 for line in lines if ins._CONT_RE.match(line)),
                cont, name)
            rows = ins._exhibit_tuples(lines, start, end, raw)
            self.assertEqual(len(rows), strict, name)
            total_b += len(raw)
            total_s += strict
        self.assertEqual((total_b, total_s), (1759, 459))
        self.assertEqual(
            [ins.EXHIBITS[n][1] - ins.EXHIBITS[n][0]
             for n in ins.EXHIBIT_NAMES[:5]], [134] * 5)
        self.assertEqual(exhibits["bin_setup_e91c0_head"][0][0], 0x41)
        mine = []
        ins.collect_ranges(rec, mine)
        self.assertEqual(sorted(mine), sorted(
            (ins.EXHIBITS[n][0], ins.EXHIBITS[n][1])
            for n in ins.EXHIBIT_NAMES))
        for anchor in ins.ANCHORS:
            self.assertNotIn(anchor, mine)
        self.assertEqual(ins._check_manifest(PACKET, ROOT), 26)

    def test_merged_guards(self):
        for condition in (1, 0, "false", "", None, [1]):
            with self.assertRaisesRegex(
                    TypeError, "exact bool condition and str message"):
                ins.check(condition, "checked fact")
        for message in (123, None, b"x"):
            with self.assertRaisesRegex(
                    TypeError, "exact bool condition and str message"):
                ins.check(True, message)
        ins.check(True, "checked fact")
        elf = synthetic_phdr_elf()
        self.assertEqual(ins.va_to_off(elf, 0x2000), 0x1000)
        self.assertEqual(ins.va_to_off(elf, 0x2FFF), 0x1FFF)
        self.assertIsNone(ins.va_to_off(elf, 0x3000))
        for bad in (True, 8192.0, "0x2000", None):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins.va_to_off(elf, bad)
        with self.assertRaises(ValueError):
            ins.va_to_off(elf, -1)
        self.assertEqual(ins._range_num(0x636EF10), 0x636EF10)
        self.assertEqual(ins._range_num("0x636ef10"), 0x636EF10)
        self.assertEqual(ins._range_num("636ef10"), 0x636EF10)
        for bad in (True, 134.0, None, "-0x1000", "0x1_000",
                    " 0x1000", "0X1000", "0xABC", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._range_num(bad)

    def test_range_and_collector_controls(self):
        self.assertEqual(
            ins.parse_range_value("0x636ef10..0x636ef96"),
            (0x636EF10, 0x636EF96))
        self.assertEqual(
            ins.parse_range_value("0x1000..0x1010 (16 bytes)"),
            (0x1000, 0x1010))
        self.assertEqual(ins.parse_range_value([0x1000, 0x2000]),
                         (0x1000, 0x2000))
        self.assertEqual(ins.parse_range_value(["0x1000", "0x2000"]),
                         (0x1000, 0x2000))
        self.assertIsNone(ins.parse_range_value("not a range"))
        self.assertIsNone(ins.parse_range_value(42))
        self.assertIsNone(ins.parse_range_value(None))

        class StrSub(str):
            pass

        class ListSub(list):
            pass

        for bad in ("0x2000..0x1000", "0x1000..0x1000",
                    "-0x1000..0x2000", "0x1_000..0x2000",
                    "1000..2000", "0x1000..0x2000..0x3000",
                    "garbage..more", "0x1000..0x1010 (15 bytes)",
                    StrSub("0x1000..0x2000"), ListSub([0x1000, 0x2000]),
                    [True, 0x2000], [4096.9, 8192], [-1, 0x2000],
                    [None, 0x2000], [0x2000, 0x1000]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_range_value(bad)
        out = []
        ins.collect_ranges(
            {"exhibits": [{"range": "0x1000..0x2000"}],
             "cited": [{"range": "0x63b8820..0x63b8d85"}],
             "fde": {"range": "0x1000..0x2000"},
             "windows": {"w": {"start": 0x3000, "end": "0x4000"}}},
            out)
        self.assertEqual(sorted(out), [(0x1000, 0x2000),
                                       (0x3000, 0x4000)])
        cyclic = {"exhibits": []}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins.collect_ranges(cyclic, [])
        for bad in ({"exhibits": [{"range": "garbage..more"}]},
                    {"exhibits": "opt_hpa"},
                    {"exhibits": [42]},
                    {1: {"range": "0x1000..0x2000"}}):
            with self.subTest(bad=repr(bad)[:60]):
                with self.assertRaises(ValueError):
                    ins.collect_ranges(bad, [])
        with self.assertRaises(TypeError):
            ins.collect_ranges({}, ())

    def test_records_tamper_refused(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(rec, ins.EXPECTED_RECORDS)
        for bad in (b'{"a": 1, "a": 2}', b'{"a": NaN}',
                    b'{"a": Infinity}',
                    b'{"a": 1} trailing'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._read_records(bad)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            tampered = json.loads(raw)
            tampered["leaves"][0]["file_byte"] = False
            (packet / "records.json").write_text(json.dumps(tampered))
            with self.assertRaisesRegex(ValueError, "not exact"):
                ins._check_packet(packet)
            tampered = json.loads(raw)
            tampered["total_claimed_bytes"] = 1759.0
            (packet / "records.json").write_text(json.dumps(tampered))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_exhibit_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            hex_path = packet / "opt_hpa.hex"
            flipped = bytearray(hex_path.read_bytes())
            flipped[10] ^= 0xFF
            hex_path.write_bytes(bytes(flipped))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            shutil.copytree(PACKET, packet, dirs_exist_ok=True)
            obj_path = packet / "opt_hpa.objdump.txt"
            lines = obj_path.read_text().splitlines()
            del lines[20]
            obj_path.write_text("\n".join(lines) + "\n")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            shutil.copytree(PACKET, packet, dirs_exist_ok=True)
            text = obj_path.read_text().replace(
                " 636ef10:", " 636EF10:", 1)
            obj_path.write_text(text)
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with self.assertRaises(ValueError):
            ins.strict_count(["garbage line"])
        self.assertEqual(ins.strip_header(
            ["x:     file format elf64-x86-64", "keep"]), ["keep"])

    def test_manifest_and_symlink_refused(self):
        entries = ins._manifest_entries(
            (PACKET / "MANIFEST.sha256").read_text())
        self.assertEqual([name for _h, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 26)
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
            # A temp copy still verifies: sibling entries resolve
            # at the repo root, as merged.
            self.assertEqual(ins._check_manifest(packet, ROOT), 26)
            os.remove(packet / "records.json")
            os.symlink(PACKET / "records.json", packet / "records.json")
            with self.assertRaisesRegex(ValueError, "symlink"):
                ins._check_packet(packet)
            with self.assertRaisesRegex(ValueError, "symlink"):
                ins._check_manifest(packet, ROOT)

    def test_elf_and_eh_frame_synthetic(self):
        elf = synthetic_elf(synthetic_eh_frame())
        secs = ins.section_map(elf)
        self.assertEqual(secs[".text"][3], 0x2000)
        self.assertEqual(secs[".text"][4], 0x1000)
        self.assertEqual(len(secs[".eh_frame"]), 10)
        start, end = ins.EXHIBITS["opt_hpa"][:2]
        self.assertEqual(ins.parse_eh_frame(elf, secs),
                         {start: end - start})
        self.assertEqual(
            ins.parse_eh_frame(synthetic_elf(),
                               ins.section_map(synthetic_elf())), {})
        self.assertEqual(ins._sections(elf)[".text"][:3],
                         (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(elf), [])

        class BytesSub(bytes):
            pass

        for bad in (BytesSub(elf), memoryview(elf), elf[:40],
                    b"\x7fELF" + bytes(60)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    ins.section_map(bad)
        truncated = synthetic_eh_frame() + b"\x01" * 8
        bad_elf = synthetic_elf(truncated)
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(bad_elf, ins.section_map(bad_elf))
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(elf, {})

    def test_rip_target_and_overlaps(self):
        self.assertEqual(ins.rip_target(0x1000, 0x1029, 0x100), 0x1129)
        for bad in (True, 4096.0, "0x1000", None):
            with self.assertRaises(TypeError):
                ins.rip_target(bad, 0x1029, 0)
        self.assertTrue(ins.overlaps((0x1000, 0x2000), (0x1FFF, 0x3000)))
        self.assertFalse(ins.overlaps((0x1000, 0x2000), (0x2000, 0x3000)))
        with self.assertRaises(TypeError):
            ins.overlaps((True, 0x2000), (0x1000, 0x3000))

    def test_main_fails_closed_without_binary(self):
        binary = ROOT / "artifacts" / "node" / "115" / "hl-node"
        if binary.exists():
            self.skipTest("binary present")
        argv = sys.argv
        sys.argv = ["node115_lu_opt_leaves_bin_cleanup.py"]
        try:
            self.assertEqual(ins.main(), 1)
        finally:
            sys.argv = argv


if __name__ == "__main__":
    unittest.main()
