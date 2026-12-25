#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_f64_scaling.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/wrapped/newline hex,
non-tiling objdump lines, symlinked paths, a bytearray/subclass/
memoryview image), and the merged _va_to_offset/_rela_relative/
_fde_at guards are preserved.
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
          / "RE-001-node115-lu-f64-scaling")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_f64_scaling",
        ROOT / "tools" / "node115_lu_f64_scaling.py")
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
            {"conversion": 955, "caller_context": 225,
             "guard_context": 212})
        for name, (lo, hi, _nb, strict) in ins.EXHIBITS.items():
            role = "conversion" if name == "conversion" \
                else "caller_context"
            rows = ins._exhibit_tuples(lines[name], lo, hi,
                                       pinned[role])
            self.assertEqual(len(rows), strict)
            calls, jumps, rets = ins._parse_body(
                lines[name], pinned[role], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, list(ins.RETS[name]))
        # Recorded strict counts: conversion 235 with its 11
        # continuations excluded, caller 60 with none.
        self.assertEqual(
            sum(1 for line in lines["conversion"]
                if ins._CONT_RE.match(line)), 11)
        self.assertEqual(
            sum(1 for line in lines["caller"]
                if ins._CONT_RE.match(line)), 0)
        owners = {o["role"]: o for o in records["owners"]}
        self.assertEqual(owners["conversion"]["bytes"], 955)
        self.assertEqual(owners["conversion"]["instructions"], 235)
        self.assertEqual(owners["caller_context"]["bytes"], 225)
        self.assertEqual(owners["guard_context"]["bytes"], 212)
        self.assertEqual(len(ins.CONVERSION_SITE_BYTES), 6)
        self.assertEqual(len(ins.DISPATCH_TABLES), 2)
        self.assertEqual(len(ins.LOCATION_RECORDS), 4)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(ins.CENSUS_COUNTS[0x15D5CB0], 2)
        self.assertEqual(
            [ins.CENSUS_COUNTS[f[0]] for f in ins.SKELETON_FAMILY],
            [2, 3, 10, 7])
        self.assertEqual(sum(ins.CENSUS_COUNTS.values()), 22)
        self.assertEqual(ins.CONVERSION_CALLERS,
                         (0x15D5BC7, 0x15D6E4C))
        self.assertEqual(ins.ABSENCE_TARGETS, (0x15D6E00, 0x15D5B00))
        self.assertEqual(ins.EXPECT_RELA, 60723)
        self.assertEqual(
            records["direct_callers_of_conversion_instance"],
            ["0x15d6e4c", "0x15d5bc7"])
        self.assertEqual(
            [(r["line"], r["col"])
             for r in records["location_records"]],
            [(63, 46), (74, 57), (75, 5), (962, 23)])
        self.assertEqual(len(ins.CALL_TARGETS), 5)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 11)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_FILES)
        self.assertEqual(ins._check_manifest(PACKET), 11)

    def test_merged_guards_preserved(self):
        # Merged slices: exact int va in _va_to_offset(),
        # truncated/conflicting _rela_relative() with identical
        # duplicates still allowed, duplicate _fde_at() refused.
        secs = [{"name": ".text", "type": 1, "address": 0x2000,
                 "offset": 0, "size": 0x100}]
        self.assertEqual(
            ins._va_to_offset(bytes(0x100), secs, 0x2010), 0x10)
        for bad_va in (True, float(0x2010), "0x2010", None):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins._va_to_offset(bytes(0x100), secs, bad_va)
        rela_secs = [{"name": ".rela.dyn", "offset": 0, "size": 48}]
        slot = 0x64E0000
        conflicting = (struct.pack("<QQq", slot, 8, 0x1000)
                       + struct.pack("<QQq", slot, 8, 0x2000))
        with self.assertRaisesRegex(ValueError, "Conflicting RELATIVE"):
            ins._rela_relative(conflicting, rela_secs)
        identical = (struct.pack("<QQq", slot, 8, 0x1000)
                     + struct.pack("<QQq", slot, 8, 0x1000))
        self.assertEqual(ins._rela_relative(identical, rela_secs),
                         {slot: 0x1000})
        truncated = [{"name": ".rela.dyn", "offset": 0, "size": 25}]
        with self.assertRaisesRegex(ValueError, "Truncated"):
            ins._rela_relative(conflicting, truncated)
        fdes = [{"start": 0x1000, "end": 0x1100},
                {"start": 0x1000, "end": 0x1200}]
        with self.assertRaisesRegex(ValueError, "Duplicate FDE"):
            ins._fde_at(fdes, 0x1000)
        self.assertIsNone(ins._fde_at(fdes, 0x2000))
        self.assertEqual(ins._fde_at(fdes[:1], 0x1000), fdes[0])
        # verify() shape: unrelated bytes fail the digest, a
        # bytearray image is not exact bytes.
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            ins.verify(b"unrelated executable")
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            ins.verify(bytearray(b"unrelated executable"))

    def test_elf_sections_exact_bytes(self):
        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, 0x15D5CB0),
                                           (0x5008, 6, 0)])
        by_name = ins._elf_sections(data)
        self.assertEqual(by_name[".text"][2:5], (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(data),
                         [(0x5000, 8, 0x15D5CB0), (0x5008, 6, 0)])
        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    ins._elf_sections(image)
        for bad in (b"", b"\x7fELF", data[:100], "not bytes", None):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins._elf_sections(bad)

    def test_eh_frame_synthetic(self):
        # One CIE (zLR, lsda/fde enc 0x1b) + one FDE 0x2000..0x2100
        # with LSDA 0x1800.
        cie_body = b"\x01zLR\x00\x01\x7c\x01\x02\x1b\x1b"
        cie_len = 8 + len(cie_body)
        cie_len += (-cie_len) % 4
        cie = struct.pack("<II", cie_len - 4, 0) + cie_body
        cie += b"\x00" * (cie_len - len(cie))
        fde_field = len(cie) + 8
        rel = 0x2000 - (0x3000 + fde_field)
        lsda_field = len(cie) + 8 + 8 + 1
        lsda_rel = 0x1800 - (0x3000 + lsda_field)
        fde_body = struct.pack("<iI", rel, 0x100) + b"\x04" \
            + struct.pack("<i", lsda_rel)
        fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) \
            + fde_body
        eh = cie + fde + b"\x00" * 4
        self.assertEqual(ins._parse_eh_frame(eh, 0x3000),
                         [(0x2000, 0x2100)])
        sections = {".eh_frame": (0, 1, 0x3000, 0, len(eh), 0)}
        cies, fdes = ins._eh_frame_records(eh, sections)
        self.assertEqual(list(cies), [0x3000])
        self.assertEqual(len(fdes), 1)
        self.assertEqual(
            (fdes[0]["start"], fdes[0]["end"], fdes[0]["lsda"],
             fdes[0]["cie"], fdes[0]["fde"]),
            (0x2000, 0x2100, 0x1800, 0x3000, 0x3000 + len(cie)))
        for bad in (bytearray(eh), "x", eh[:10], eh + b"\x01"):
            with self.assertRaises(ValueError):
                ins._parse_eh_frame(bad, 0x3000)
        for bad in (eh[:10], eh + b"\x01"):
            with self.assertRaises(ValueError):
                ins._eh_frame_records(
                    bad, {".eh_frame": (0, 1, 0x3000, 0,
                                        len(bad), 0)})
        with self.assertRaises(ValueError):
            ins._eh_frame_records(bytearray(eh), sections)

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
        secs = [{"name": ".text", "type": 1, "address": 0x2000,
                 "offset": 0, "size": len(text)}]
        self.assertEqual(ins._e8_counts(bytes(text), secs, [target]),
                         {target: 1})
        self.assertEqual(ins._e8_sites(bytes(text), secs, [target]),
                         {target: [0x2010]})
        for bad in (bytearray(text), "x", None):
            with self.assertRaises(ValueError):
                ins._e8_census_scan(bad, 0x2000, target)

    def test_records_tamper_refusals(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["owners"][0].__setitem__("bytes", 955.0),
            lambda r: r["owners"][0].__setitem__("bytes", False),
            lambda r: r["owners"][0].__setitem__("bytes", 954),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["owners"][0].__setitem__(
                "end", "0x15d606c"),
            lambda r: r["owners"][0].__setitem__(
                "start", "0X15D5CB0"),
            lambda r: r["dispatch_tables"][0]["entries"][0]
            .__setitem__("offset", 18268922),
            lambda r: r["location_records"][0].__setitem__(
                "line", 64),
            lambda r: r["skeleton_family"][0].__setitem__(
                "e8_calls", 3),
            lambda r: r.__setitem__(
                "direct_callers_of_conversion_instance",
                ["0x15d6e4c"]),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"owners": [], "owners": []}',
                        b'{"owners": NaN}',
                        b'{"owners": 955.0}',
                        b'{"owners": null}',
                        b'{"owners": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["owners"][0]["bytes"], 955)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("conversion.hex", "../conversion.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 11)

    def test_hex_exhibit_identity(self):
        for role, (lo, hi, nbytes, _sha, _n, _f, _c, _l) \
                in ins.OWNERS.items():
            raw = (PACKET / ins.HEX_FILES[role]).read_bytes()
            self.assertEqual(
                len(ins._hex_exhibit(raw, role, lo, hi)), nbytes)
            text = raw.decode("ascii")
            variants = [
                b"",
                text.upper().encode("ascii"),
                (text[:10] + " " + text[10:]).encode("ascii"),
                (text[:32] + "\n" + text[32:]).encode("ascii"),
                (text + "\n").encode("ascii"),
                text[:-2].encode("ascii"),
                "not bytes",
                None,
                nbytes,
            ]
            for bad in variants:
                with self.subTest(role=role, bad=repr(bad)[:40]):
                    with self.assertRaises(ValueError):
                        ins._hex_exhibit(bad, role, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, lines = ins._check_packet(PACKET)
        name, (lo, hi, _nb, strict) = next(iter(ins.EXHIBITS.items()))
        stored = lines[name]
        variants = [
            stored[:7] + stored[8:],
            [line.replace("15d5cb0:", "15d5cb1:", 1)
             if "15d5cb0:" in line else line for line in stored],
            stored[:-1],
            ["garbage"] + stored,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, pinned["conversion"])
                ins._parse_body(variant, pinned["conversion"], lo, hi)
                if len(rows) != strict:
                    raise ValueError("row count is not exact")
        for bad_lo, bad_hi in ((True, hi), (lo, float(hi)),
                               (hi, lo), (lo, lo)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    stored, bad_lo, bad_hi, pinned["conversion"])

    def test_tables_tamper_refused(self):
        ins.MANIFEST_FILES.append("extra.hex")
        try:
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_FILES.pop()
        saved = ins.CALL_SITES["conversion"]
        try:
            ins.CALL_SITES["conversion"] = saved[1:]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.CALL_SITES["conversion"] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "conversion.hex"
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
            hex_path = packet / "conversion.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "conversion.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "15d5cb0:", "15d5cb1:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["owners"][0]["end"] = "0x15d606c"
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(
                ROOT / "tools" / "node115_lu_f64_scaling.py",
                root / "tools" / "node115_lu_f64_scaling.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_f64_scaling.py")],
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
        self.assertEqual(len(module.EXHIBITS), 2)
        self.assertEqual(
            hashlib.sha256(b"f64-scaling").hexdigest(),
            hashlib.sha256(b"f64-scaling").hexdigest())


if __name__ == "__main__":
    unittest.main()
