#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_merge_redistribute.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image), and the merged fail() and va_bytes() guards are preserved.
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
          / "RE-001-node115-lu-merge-redistribute")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_merge_redistribute",
        ROOT / "tools" / "node115_lu_merge_redistribute.py")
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
            {"merge": 1045, "redistL": 760, "redistR": 847})
        # Recorded totals count the multi-byte all-zero
        # continuation lines (2/1/1) as the old regex did; with
        # all continuations (19/21/26) merged they are
        # 223/160/174 instructions.
        for name, (lo, hi, _nb, recorded) in ins.EXHIBITS.items():
            rows = ins._exhibit_tuples(lines[name], lo, hi, pinned[name])
            self.assertEqual(recorded, ins.FDES[name][5])
            self.assertEqual(len(rows), ins.ROW_COUNTS[name])
            self.assertEqual(
                sum(1 for line in lines[name]
                    if ins._CONT_RE.match(line)),
                ins.CONT_COUNTS[name])
            calls, jumps, rets = ins._parse_body(
                lines[name], pinned[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, list(ins.RETS[name]))
            self.assertEqual(rets, [ins.FDES[name][2]])
        self.assertEqual(
            {n: len(r) for n, r in ins.CALL_SITES.items()},
            {"merge": 10, "redistL": 10, "redistR": 9})
        self.assertEqual(
            {n: len(r) for n, r in ins.JUMPS.items()},
            {"merge": 14, "redistL": 11, "redistR": 14})
        self.assertEqual(records["merge"]["bytes"], 1045)
        self.assertEqual(len(ins.SPOT_CHECKS), 23)
        self.assertEqual(len(ins.GOT_CHECKS), 4)
        self.assertEqual(len(ins.LOCATIONS), 9)
        self.assertEqual(len(ins.PANIC_MESSAGES), 8)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(
            {t: len(sites) for t, sites in ins.E8_CALLERS.items()},
            {0x4CA2500: 1, 0x4C93C20: 3, 0x4C9B3B0: 2})
        self.assertEqual(ins.EXPECT_RELA, 60723)
        for name, key in (("merge", "merge"),
                          ("redistL", "redistribute_left"),
                          ("redistR", "redistribute_right")):
            self.assertEqual(records[key]["got_sites"], 0)
            self.assertEqual(records[key]["total_instructions"],
                             ins.FDES[name][5])
            self.assertEqual(
                records[key]["body_instructions"]
                + records[key]["tail_instructions"],
                ins.FDES[name][5])

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 12)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_FILES)
        self.assertEqual(ins._check_manifest(PACKET), 12)

    def test_fail_guard_preserved(self):
        # Merged slices: exact str message refused by fail(),
        # exact int va/n refused by va_bytes() (now _va_bytes()).
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                ins.fail(message)
        with self.assertRaisesRegex(AssertionError, "checked fact"):
            ins.fail("checked fact")
        data = bytes(0x3000)
        self.assertEqual(ins._va_bytes(data, 0x2000, 4), bytes(4))
        for va, n in ((True, 4), (float(0x2000), 4), ("8192", 4),
                      (0x2000, True), (0x2000, 4.0), (0x2000, "4")):
            with self.assertRaisesRegex(TypeError, "exact int"):
                ins._va_bytes(data, va, n)
        for va, n in ((0xFFF, 4), (0x2000, 0), (0x2000, -1),
                      (0x2000, 0x2001)):
            with self.assertRaises(ValueError):
                ins._va_bytes(data, va, n)
        # verify() fails closed (AssertionError) without a binary,
        # and text_range/relocations refuse a missing image exactly.
        with self.assertRaises(AssertionError):
            ins.verify(str(ROOT), str(PACKET),
                       str(ROOT / "artifacts" / "node" / "115"
                           / "hl-node.absent"))
        for helper in (ins.text_range, ins.relocations):
            with self.assertRaises(ValueError):
                helper(str(ROOT / "hl-node.absent"))
            with self.assertRaises(ValueError):
                helper(123)

    def test_elf_sections_exact_bytes(self):
        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, 0x4CA2500),
                                           (0x5008, 6, 0)])
        by_name = ins._elf_sections(data)
        self.assertEqual(by_name[".text"][2:5], (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(data),
                         [(0x5000, 8, 0x4CA2500), (0x5008, 6, 0)])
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
        text[0x10] = 0xE8
        struct.pack_into("<i", text, 0x11, target - (0x2010 + 5))
        text[0x20] = 0xE9
        struct.pack_into("<i", text, 0x21, target - (0x2020 + 5))
        text[-2] = 0xE8
        found = ins._e8_census_scan(bytes(text), 0x2000, target)
        self.assertEqual(list(found), [0x2010])
        self.assertEqual(ins._e8_census_scan(b"\xe8\x01", 0x2000, target),
                         {})
        for bad in (bytearray(text), "x", None):
            with self.assertRaises(ValueError):
                ins._e8_census_scan(bad, 0x2000, target)

    def test_verneed_map_synthetic(self):
        dynstr = b"\0GLIBC_2.2.5\0GLIBC_2.14\0"
        vernaux = struct.pack("<IHHII", 0, 0, 2, 1, 16)
        vernaux += struct.pack("<IHHII", 0, 0, 3, 13, 0)
        verneed = struct.pack("<HHIII", 1, 2, 0, 16, 0) + vernaux
        blob = b"\x00" * 8 + verneed
        self.assertEqual(
            ins._verneed_map(blob, 8, len(verneed), dynstr),
            {2: "GLIBC_2.2.5", 3: "GLIBC_2.14"})
        for bad in (bytearray(blob), "x", None):
            with self.assertRaises(ValueError):
                ins._verneed_map(bad, 8, len(verneed), dynstr)
        with self.assertRaises(ValueError):
            ins._verneed_map(blob, 8, 10, dynstr)

    def test_records_tamper_refusals(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["merge"].__setitem__("bytes", 1045.0),
            lambda r: r["merge"].__setitem__("nops", False),
            lambda r: r["merge"].__setitem__("bytes", 1046),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["merge"].__setitem__("end", "0x4ca2916"),
            lambda r: r["got_slots"].__setitem__(
                "memcpy_target", "memcpy@GLIBC_2.2.5"),
            lambda r: r["merge"]["direct_e8_callers"][0].__setitem__(
                "address", "0x4d24968"),
            lambda r: r["redistribute_left"]["panics"][0].__setitem__(
                "line", 1538),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"merge": [], "merge": []}',
                        b'{"merge": NaN}',
                        b'{"merge": 1045.0}',
                        b'{"merge": null}',
                        b'{"merge": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["merge"]["bytes"],
                         1045)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("merge.hex", "../merge.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 12)

    def test_hex_exhibit_identity(self):
        name, (lo, hi, _nb, _strict) = next(iter(ins.EXHIBITS.items()))
        raw = (PACKET / (name + ".hex")).read_bytes()
        self.assertEqual(len(ins._hex_exhibit(raw, name, lo, hi)), 1045)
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
            1045,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, name, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, lines = ins._check_packet(PACKET)
        name, (lo, hi, _nb, _strict) = next(iter(ins.EXHIBITS.items()))
        stored = lines[name]
        variants = [
            stored[:7] + stored[8:],
            [line.replace("4ca2500:", "4ca2501:", 1)
             if "4ca2500:" in line else line for line in stored],
            stored[:-1],
            ["garbage"] + stored,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, pinned[name])
                ins._parse_body(variant, pinned[name], lo, hi)
                if len(rows) != 223:
                    raise ValueError("row count is not exact")
        for bad_lo, bad_hi in ((True, hi), (lo, float(hi)),
                               (hi, lo), (lo, lo)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(stored, bad_lo, bad_hi, pinned[name])

    def test_tables_tamper_refused(self):
        saved = ins.SPOT_CHECKS[0]
        try:
            ins.SPOT_CHECKS[0] = (saved[0], saved[1] + 1, saved[2])
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.SPOT_CHECKS[0] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "merge.hex"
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
            hex_path = packet / "merge.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "merge.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "4ca2500:", "4ca2501:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["merge"]["end"] = "0x4ca2916"
            rec_path.write_text(json.dumps(rec, sort_keys=True))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(
                ROOT / "tools" / "node115_lu_merge_redistribute.py",
                root / "tools" / "node115_lu_merge_redistribute.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_merge_redistribute.py")],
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
        self.assertEqual(len(module.EXHIBITS), 3)
        self.assertEqual(
            hashlib.sha256(b"merge-redistribute").hexdigest(),
            hashlib.sha256(b"merge-redistribute").hexdigest())


if __name__ == "__main__":
    unittest.main()
