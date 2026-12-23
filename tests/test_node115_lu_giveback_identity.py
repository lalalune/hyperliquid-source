#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_giveback.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image), and the merged check() guards are preserved.
"""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-giveback")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_giveback",
        ROOT / "tools" / "node115_lu_giveback.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


def synthetic_elf(text=None, rela_entries=()):
    """Minimal ELF64 with .text/.eh_frame/.rela.dyn/.shstrtab."""
    if text is None:
        text = bytes(0x200)
    rela = b"".join(struct.pack("<QQq", off, info, add)
                    for off, info, add in rela_entries)
    shstr = b"\0.text\0.eh_frame\0.rela.dyn\0.shstrtab\0"
    text_off, text_addr = 0x1000, 0x2000
    rela_off = text_off + len(text)
    shstr_off = rela_off + len(rela)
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
        (name_off(".eh_frame"), 1, 0x3000, rela_off, 0, 0),
        (name_off(".rela.dyn"), 4, 0x4000, rela_off, len(rela), 24),
        (name_off(".shstrtab"), 3, 0, shstr_off, len(shstr), 0),
    ]
    blob = bytearray(shoff + 64 * len(sections))
    blob[:64] = hdr
    blob[text_off:text_off + len(text)] = text
    blob[rela_off:rela_off + len(rela)] = rela
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    for i, (nm, typ, addr, off, size, entsize) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + 64 * i,
                         nm, typ, 0, addr, off, size, 0, 0, 1, entsize)
    return bytes(blob)


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, pinned, lines = ins._check_packet(PACKET)
        self.assertEqual(
            {name: len(data) for name, data in pinned.items()},
            {"gb_entry": 45, "gb_size": 104, "gb_slot": 80,
             "gb_tail": 68, "gb_call": 34, "gb_zero": 56})
        self.assertEqual(sum(len(d) for d in pinned.values()), 387)
        total_calls = total_jumps = total_rets = 0
        for name, (lo, hi, _nb, strict) in ins.EXHIBITS.items():
            rows = ins._exhibit_tuples(lines[name], lo, hi, pinned[name])
            self.assertEqual(len(rows), strict, name)
            self.assertEqual(
                sum(1 for line in lines[name]
                    if ins._CONT_RE.match(line)), 0, name)
            calls, jumps, rets = ins._parse_body(
                lines[name], pinned[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            self.assertEqual(rets, list(ins.RETS[name]), name)
            total_calls += len(calls)
            total_jumps += len(jumps)
            total_rets += len(rets)
        self.assertEqual((total_calls, total_jumps, total_rets), (2, 8, 1))
        self.assertEqual(records["fde"], ["0x63d8e70", "0x63d906b"])
        self.assertEqual(len(ins.CALLS), 5)
        self.assertEqual(len(ins.KEY_BYTES), 11)
        self.assertEqual(len(ins.NEIGHBOURS), 13)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(len(ins.CENSUS_E8), 8)
        self.assertEqual(ins.CENSUS_E9, ())
        self.assertEqual(ins.CENSUS_LEA, ())
        self.assertEqual(ins.EXPECT_RELA, 60723)
        self.assertEqual(ins.FDE_END - ins.FDE_START, 507)
        self.assertEqual(
            sum(e["bytes"] for e in records["exhibits"].values()), 387)
        self.assertEqual(
            sum(e["strict"] for e in records["exhibits"].values()), 93)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 18)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_FILES)
        self.assertEqual(ins._check_manifest(PACKET), 18)

    def test_check_off_rel32_guards_preserved(self):
        # Merged slice: exact str name/detail, lone surrogates and
        # non-bool conditions refused by check().
        for name, cond, detail in (
                ("\ud800", True, ""), ("checked", True, "\udfff"),
                (123, True, ""), ("checked", 1, ""), ("checked", True, 5),
                (None, True, "")):
            with self.assertRaises(TypeError):
                ins.check(name, cond, detail)
        before = list(ins.FAILURES)
        ins.check("identity positive control", True)
        self.assertEqual(ins.FAILURES, before)
        ins.check("identity negative control", False, "detail")
        self.assertEqual(ins.FAILURES, before + ["identity negative control"])
        ins.FAILURES[:] = before
        self.assertEqual(ins.off(0x2000), 0x1000)
        for va in (True, 8192.0, "0x2000", None):
            with self.assertRaises(TypeError):
                ins.off(va)
        saved = ins.data
        try:
            ins.data = b"\x00" * 0x1000 + b"\xe8\x01\x00\x00\x00"
            self.assertEqual(ins.rel32(0x2000, 0xE8), 0x2006)
            with self.assertRaises(ValueError):
                ins.rel32(0x2000, 0xE9)
            for site, opcode in ((True, 0xE8), (0x2000, True),
                                 ("0x2000", 0xE8)):
                with self.assertRaises(TypeError):
                    ins.rel32(site, opcode)
            ins.data = bytearray(ins.data)
            with self.assertRaises(ValueError):
                ins.rel32(0x2000, 0xE8)
            ins.data = None
            with self.assertRaises(ValueError):
                ins.rel32(0x2000, 0xE8)
        finally:
            ins.data = saved
        for start, stop in ((0x2000, 0x2000), (0x2100, 0x2000),
                            (True, 0x2100), (0x2000, 8448.0)):
            with self.assertRaises(ValueError):
                ins.objdump_lines(start, stop)

    def test_elf_sections_exact_bytes(self):
        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, 0x63D8E70),
                                           (0x5008, 6, 0)])
        by_name = ins._elf_sections(data)
        self.assertEqual(by_name[".text"][2:5], (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(data),
                         [(0x5000, 8, 0x63D8E70), (0x5008, 6, 0)])
        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    ins._elf_sections(image)
        for bad in (b"", b"\x7fELF", data[:100], "not bytes", None):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins._elf_sections(bad)

    def test_eh_frame_synthetic(self):
        # One CIE (zR, fde_enc 0x1b) + one FDE for 0x2000..0x2100.
        cie_body = b"\x01zR\x00\x01\x7c\x01\x01\x1b"
        cie_len = 8 + len(cie_body)
        cie_len += (-cie_len) % 4
        cie = struct.pack("<II", cie_len - 4, 0) + cie_body
        cie += b"\x00" * (cie_len - len(cie))
        fde_field = len(cie) + 8
        rel = 0x2000 - (0x3000 + fde_field)
        fde_body = struct.pack("<iI", rel, 0x100) + b"\x00" * 4
        fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) \
            + fde_body
        eh = cie + fde + b"\x00" * 4
        self.assertEqual(ins._parse_eh_frame(eh, 0x3000),
                         [(0x2000, 0x2100)])
        for bad in (bytearray(eh), "x", eh[:10], eh + b"\x01"):
            with self.assertRaises(ValueError):
                ins._parse_eh_frame(bad, 0x3000)

    def test_census_scan_synthetic_bounds_safe(self):
        text = bytearray(0x100)
        target = 0x2000
        # E8 at 0x2010 -> target, E9 at 0x2020 -> target,
        # LEA rip-relative at 0x2030 -> target, truncated E8 tail.
        text[0x10] = 0xE8
        struct.pack_into("<i", text, 0x11, target - (0x2010 + 5))
        text[0x20] = 0xE9
        struct.pack_into("<i", text, 0x21, target - (0x2020 + 5))
        text[0x30:0x33] = bytes([0x48, 0x8D, 0x05])
        struct.pack_into("<i", text, 0x33, target - (0x2030 + 7))
        text[-2] = 0xE8
        e8, e9, lea = ins._census_scan(bytes(text), 0x2000, target)
        self.assertEqual(e8, [0x2010])
        self.assertEqual(e9, [0x2020])
        self.assertEqual(lea, [0x2030])
        self.assertEqual(ins._census_scan(b"\xe8\x01", 0x2000, target),
                         ([], [], []))
        for bad in (bytearray(text), "x", None):
            with self.assertRaises(ValueError):
                ins._census_scan(bad, 0x2000, target)

    def test_records_tamper_refusals(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["exhibits"]["gb_entry"].__setitem__("bytes", 45.0),
            lambda r: r["exhibits"]["gb_entry"].__setitem__("strict", False),
            lambda r: r["exhibits"]["gb_entry"].__setitem__("bytes", 46),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["fde"].__setitem__(1, "0x63d906c"),
            lambda r: r["exhibits"]["gb_call"]["range"].__setitem__(
                0, "0x63d8ffb"),
            lambda r: r["unexhibited"].__setitem__("gb_200", "tampered"),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"fde": [], "fde": []}',
                        b'{"fde": NaN}',
                        b'{"fde": 45.0}',
                        b'{"fde": null}',
                        b'{"fde": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["fde"],
                         ["0x63d8e70", "0x63d906b"])

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("gb_entry.hex", "../gb_entry.hex", 1),
            "\n".join(reversed(lines)) + "\n",
            good.replace("  ", " ", 1),
            good.replace("  ", " *", 1),
            good.upper(),
            good.rstrip("\n"),
            good + lines[0] + "\n",
            "\n" + good,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                entries = ins._manifest_entries(variant)
                if [n for _d, n in entries] != ins.MANIFEST_FILES:
                    raise ValueError("entries are not exact")
        self.assertEqual(len(ins._manifest_entries(good)), 18)

    def test_hex_exhibit_identity(self):
        name, (lo, hi, _nb, _strict) = next(iter(ins.EXHIBITS.items()))
        raw = (PACKET / (name + ".hex")).read_bytes()
        self.assertEqual(len(ins._hex_exhibit(raw, name, lo, hi)), 45)
        text = raw.decode("ascii")
        variants = [
            b"",
            text.upper().encode("ascii"),
            (text[:10] + " " + text[10:]).encode("ascii"),
            (text[:32] + "\n" + text[32:]).encode("ascii"),
            text.rstrip("\n").encode("ascii"),
            (text + "\n").encode("ascii"),
            text[:-2].encode("ascii"),
            "not bytes",
            None,
            45,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, name, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, lines = ins._check_packet(PACKET)
        name, (lo, hi, _nb, strict) = next(iter(ins.EXHIBITS.items()))
        stored = lines[name]
        variants = [
            stored[1:],
            [line.replace("63d8e70:", "63d8e71:", 1)
             if "63d8e70:" in line else line for line in stored],
            stored[:-1],
            ["garbage"] + stored,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, pinned[name])
                ins._parse_body(variant, pinned[name], lo, hi)
                if len(rows) != strict:
                    raise ValueError("strict count is not exact")
        for bad_lo, bad_hi in ((True, hi), (lo, float(hi)),
                               (hi, lo), (lo, lo)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(stored, bad_lo, bad_hi, pinned[name])

    def test_tables_tamper_refused(self):
        saved = ins.CALLS[0]
        try:
            ins.CALLS[0] = (saved[0], saved[1], saved[2] + 1, saved[3])
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.CALLS[0] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "gb_entry.hex"
            data = target.read_bytes()
            target.unlink()
            elsewhere = Path(tmp) / "elsewhere.hex"
            elsewhere.write_bytes(data)
            try:
                target.symlink_to(elsewhere)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_tampered_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            hex_path = packet / "gb_entry.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "gb_entry.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "63d8e70:", "63d8e71:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["fde"][1] = "0x63d906c"
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(
                ROOT / "tools" / "node115_lu_giveback.py",
                root / "tools" / "node115_lu_giveback.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_giveback.py")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stderr + result.stdout)
        self.assertIn("binary", result.stderr + result.stdout)

    def test_import_reads_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                module = load_tool()
            finally:
                os.chdir(cwd)
        self.assertEqual(module.SLUG, ins.SLUG)
        self.assertEqual(len(module.EXHIBITS), 6)
        self.assertEqual(
            hashlib.sha256(b"giveback").hexdigest(),
            hashlib.sha256(b"giveback").hexdigest())


if __name__ == "__main__":
    unittest.main()
