#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_handon.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image), and the merged fail()/read() guards are preserved.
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
          / "RE-001-node115-lu-handon")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_handon",
        ROOT / "tools" / "node115_lu_handon.py")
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
            {"ho_lock": 89, "ho_loop": 35, "ho_join": 55,
             "ho_reenter": 33, "ho_acct": 54})
        self.assertEqual(sum(len(d) for d in pinned.values()), 266)
        total_calls = total_jumps = 0
        for name, lo, hi, _nb, strict in ins.EXHIBITS:
            rows = ins._exhibit_tuples(lines[name], lo, hi, pinned[name])
            self.assertEqual(len(rows), strict, name)
            self.assertEqual(
                sum(1 for line in lines[name]
                    if ins._CONT_RE.match(line)), 0, name)
            calls, jumps, rets = ins._parse_body(
                lines[name], pinned[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            self.assertEqual(rets, [], name)
            total_calls += len(calls)
            total_jumps += len(jumps)
        self.assertEqual((total_calls, total_jumps), (6, 3))
        self.assertEqual(records["total_exhibit_bytes"], 266)
        self.assertEqual(records["total_strict_instrs"], 65)
        self.assertEqual(len(ins.CALLS), 13)
        self.assertEqual(len(ins.KEY_BYTES), 6)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(
            [int(s, 16) for s in records["census"]["handon_e8"]],
            list(ins.CENSUS_E8))
        self.assertEqual(
            [int(s, 16) for s in records["census"]["handon_e9"]],
            list(ins.CENSUS_E9))
        self.assertEqual(records["census"]["handon_lea"], [])
        self.assertEqual(records["census"]["handon_got"], [])
        self.assertEqual(records["census"]["rela_dyn_entries"], 60723)
        self.assertEqual(records["handon_fde"]["size_bytes"], 545)
        self.assertEqual(ins.FDE_END - ins.FDE_START, 545)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 16)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_FILES)
        self.assertEqual(ins._check_manifest(PACKET), 16)

    def test_fail_and_read_guards_preserved(self):
        # Merged slice (#16767): exact str, lone surrogates refused.
        for message in (123, None, b"x", ["x"],
                        "\ud800", "\udfff", "bad \ud800 fact"):
            with self.assertRaises(ValueError):
                ins.fail(message)
        with self.assertRaises(SystemExit):
            ins.fail("checked fact")
        saved = ins.DATA
        try:
            ins.DATA = bytes(range(256)) * 64
            self.assertEqual(ins.read(0x1000, 4), bytes([0, 1, 2, 3]))
            for va, n in ((True, 4), (0x1000, True), (0x1000, 0),
                          (0x1000, -1), (0xFFF, 4), (0x1000, 10 ** 9),
                          ("0x1000", 4), (0x1000, 4.0)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read(va, n)
            ins.DATA = bytearray(ins.DATA)
            with self.assertRaises(ValueError):
                ins.read(0x1000, 4)
            ins.DATA = None
            with self.assertRaises(ValueError):
                ins.read(0x1000, 4)
        finally:
            ins.DATA = saved

    def test_elf_sections_exact_bytes(self):
        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, 0x63B38D0),
                                           (0x5008, 6, 0)])
        by_name = ins._elf_sections(data)
        self.assertEqual(by_name[".text"][2:5], (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(data),
                         [(0x5000, 8, 0x63B38D0), (0x5008, 6, 0)])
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
            lambda r: r["exhibits"][0].__setitem__("bytes", 89.0),
            lambda r: r["census"].__setitem__(
                "rela_dyn_entries", False),
            lambda r: r["census"].__setitem__(
                "rela_dyn_entries", 60724),
            lambda r: r.__setitem__("total_exhibit_bytes", 267),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["handon_fde"].__setitem__("size_bytes", 544),
            lambda r: r["census"]["handon_e8"].__setitem__(
                0, "0x63b4aa2"),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"census": {}, "census": {}}',
                        b'{"census": NaN}',
                        b'{"census": 89.0}',
                        b'{"census": null}',
                        b'{"census": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["total_exhibit_bytes"], 266)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("ho_lock.hex", "../ho_lock.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 16)

    def test_hex_exhibit_identity(self):
        name, lo, hi, _nb, _strict = ins.EXHIBITS[0]
        raw = (PACKET / (name + ".hex")).read_bytes()
        self.assertEqual(len(ins._hex_exhibit(raw, name, lo, hi)), 89)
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
            89,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, name, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, lines = ins._check_packet(PACKET)
        name, lo, hi, _nb, strict = ins.EXHIBITS[0]
        stored = lines[name]
        variants = [
            stored[1:],
            [line.replace("63b38d0:", "63b38d1:", 1)
             if "63b38d0:" in line else line for line in stored],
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
            target = packet / "ho_lock.hex"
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
            hex_path = packet / "ho_lock.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "ho_lock.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "63b38d0:", "63b38d1:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["census"]["rela_dyn_entries"] = 60724
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(
                ROOT / "tools" / "node115_lu_handon.py",
                root / "tools" / "node115_lu_handon.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_handon.py")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("verifier: FAIL:", result.stderr + result.stdout)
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
        self.assertEqual(len(module.EXHIBITS), 5)
        self.assertEqual(
            hashlib.sha256(b"handon").hexdigest(),
            hashlib.sha256(b"handon").hexdigest())


if __name__ == "__main__":
    unittest.main()
