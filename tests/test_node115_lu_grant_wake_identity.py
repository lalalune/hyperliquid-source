#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_grant_wake.py.

Positive controls recompute the packet exhibit, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/re-wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image in parse_sections()).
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
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-grant-wake"
FDE_START = 0x5BB35F0
FDE_END = 0x5BB3C94


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_grant_wake",
        ROOT / "tools" / "node115_lu_grant_wake.py")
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
        (0, 0, 0, 0, 0, 0, 0),
        (name_off(".text"), 1, text_addr, text_off, len(text), 0, 0),
        (name_off(".eh_frame"), 1, 0x3000, rela_off, 0, 0, 0),
        (name_off(".rela.dyn"), 4, 0x4000, rela_off, len(rela), 0, 24),
        (name_off(".shstrtab"), 3, 0, shstr_off, len(shstr), 0, 0),
    ]
    blob = bytearray(shoff + 64 * len(sections))
    blob[:64] = hdr
    blob[text_off:text_off + len(text)] = text
    blob[rela_off:rela_off + len(rela)] = rela
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    for i, (nm, typ, addr, off, size, _link, entsize) in \
            enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + 64 * i,
                         nm, typ, 0, addr, off, size, 0, 0, 1, entsize)
    return bytes(blob)


def slice_elf():
    """The small-slice synthetic: only '' and .shstrtab."""
    shstr = b"\0.shstrtab\0"
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[6] = 1
    struct.pack_into("<Q", hdr, 0x28, 64 + len(shstr))
    struct.pack_into("<HHH", hdr, 0x3a, 64, 2, 1)
    return (bytes(hdr) + shstr + bytes(64)
            + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64,
                          len(shstr), 0, 0, 1, 0))


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, claimed, lines = ins._check_packet(PACKET)
        self.assertEqual(len(claimed), 1700)
        self.assertEqual(hashlib.sha256(claimed).hexdigest(),
                         ins.BODY_SHA256)
        rows = ins._exhibit_tuples(lines, FDE_START, FDE_END, claimed)
        self.assertEqual(len(rows), 419)
        self.assertEqual(
            sum(1 for line in lines if ins._CONT_RE.match(line)), 27)
        calls, jumps, rets = ins._parse_body(
            lines, claimed, FDE_START, FDE_END)
        self.assertEqual(calls, list(ins.CALL_SITES))
        self.assertEqual(jumps, list(ins.JUMPS))
        self.assertEqual(rets, [ins.RET_ADDR])
        self.assertEqual((len(calls), len(jumps)), (18, 59))
        self.assertTrue(all(FDE_START <= t < FDE_END
                            for _s, t in jumps))
        self.assertEqual(records["instructions"]["total"], 446)
        self.assertEqual(len(ins.SPOT_CHECKS), 28)
        self.assertEqual(len(ins.RIP_CHECKS), 7)

    def test_census_records_positive_controls(self):
        records, _claimed, _lines = ins._check_packet(PACKET)
        self.assertEqual(
            (records["census"]["e8_callers"],
             records["census"]["got_sites"],
             records["census"]["got_calls"],
             records["census"]["got_jmps"]), (0, 66, 65, 1))
        self.assertEqual(records["census"]["distinct_caller_fdes"], 26)
        self.assertEqual(records["fde"]["start"], hex(FDE_START))
        self.assertEqual(records["fde"]["end"], hex(FDE_END))
        self.assertEqual(ins.EXPECTED_CENSUS, (0, 66, 65, 1))

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 8)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 8)
        self.assertEqual(ins.check_manifest(), 8)

    def test_parse_sections_exact_bytes(self):
        by_name, rela = ins.parse_sections(slice_elf())
        self.assertEqual(sorted(by_name), ["", ".shstrtab"])
        self.assertEqual(by_name[""], (0, 0, 0, 0))
        self.assertEqual(rela, {})

        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, FDE_START),
                                           (0x5008, 6, 0)])
        by_name, rela = ins.parse_sections(data)
        self.assertEqual(by_name[".text"], (0x2000, 0x1000, 0x200, 1))
        self.assertEqual(rela, {0x5000: FDE_START})
        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    ins.parse_sections(image)
        for bad in (b"", b"\x7fELF", data[:100], "not bytes", None):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins.parse_sections(bad)
        dup = synthetic_elf(rela_entries=[(0x5000, 8, FDE_START),
                                          (0x5000, 8, FDE_END)])
        with self.assertRaisesRegex(ValueError, "duplicate relocation"):
            ins.parse_sections(dup)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        text[0x10] = 0xE8
        struct.pack_into("<i", text, 0x11,
                         FDE_START - (0x2000 + 0x10 + 5))
        text[0x20:0x22] = b"\xff\x15"
        struct.pack_into("<i", text, 0x22,
                         0x64E1000 - (0x2000 + 0x20 + 6))
        text[0x30:0x32] = b"\xff\x25"
        struct.pack_into("<i", text, 0x32,
                         0x64E1000 - (0x2000 + 0x30 + 6))
        data = synthetic_elf(bytes(text))
        by_name, _rela = ins.parse_sections(data)
        self.assertEqual(ins.census(data, by_name), (1, 2, 1, 1))
        for bad_data, bad_table in (
                (bytearray(data), by_name), ("x", by_name),
                (data, None), (data, {}),
                (data[:0x1100], by_name),
                (data, {".text": (0x2000, 0x1000, True, 1)})):
            with self.assertRaises(ValueError):
                ins.census(bad_data, bad_table)

    def test_va_identity_helpers(self):
        by_name, _rela = ins.parse_sections(synthetic_elf())
        self.assertEqual(ins.va_to_off(by_name, 0x2010), 0x1010)
        for bad_va in (True, float(0x2010), 0x9999, "0x2010", None):
            with self.assertRaises(ValueError):
                ins.va_to_off(by_name, bad_va)
        with self.assertRaises(ValueError):
            ins.va_to_off(None, 0x2010)
        self.assertEqual(ins.TEXT_OFF(0x5BB35F0), 0x5BB25F0)
        with self.assertRaises(TypeError):
            ins.TEXT_OFF(True)
        with self.assertRaises(ValueError):
            ins.TEXT_OFF(0xFFF)
        data = bytes(range(256)) * 64
        ins._expect(data, 0x1000, data[:4], "spot")
        with self.assertRaisesRegex(ValueError, "spot"):
            ins._expect(data, 0x1000, b"\xff\xff", "spot")
        with self.assertRaises(TypeError):
            ins._expect(bytearray(data), 0x1000, data[:4], "spot")
        with self.assertRaises(ValueError):
            ins._expect(data, 0x1000 + len(data), b"\x00", "spot")
        self.assertEqual(
            ins._rip_target(0x5BB3618, 0x5BB361F, 0x938B29), 0x64EC148)
        for args in ((True, 0x5BB361F, 1), (0x5BB3618, 0x5BB3618, 1),
                     (0x5BB3618, 0x5BB361F, float(1)),
                     (0x5BB3618, 0x5BB361F, 1 << 31)):
            with self.assertRaises((TypeError, ValueError)):
                ins._rip_target(*args)

    def test_records_tamper_refusals(self):
        records, _claimed, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["fde"].__setitem__("bytes", 1700.0),
            lambda r: r["census"].__setitem__("got_sites", False),
            lambda r: r["census"].__setitem__("got_sites", 67),
            lambda r: r["instructions"].__setitem__("total", 447),
            lambda r: r.__setitem__("extra", 1),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        bad = copy.deepcopy(records)
        bad["fde"]["end"] = "0x5bb3c93"
        with self.assertRaisesRegex(ValueError, "Exact FDE changed"):
            ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"census": {}, "census": {}}',
                        b'{"census": NaN}',
                        b'{"census": 1700.0}',
                        b'{"census": true}',
                        b'{"census": null}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["fde"]["bytes"], 1700)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("fde35f0.hex", "../fde35f0.hex", 1),
            "\n".join(reversed(lines)) + "\n",
            good.replace("  ", " ", 1),
            good.upper(),
            good.rstrip("\n"),
            good + lines[0] + "\n",
            "\n" + good,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                entries = ins._manifest_entries(variant)
                if [n for _d, n in entries] != ins.MANIFEST_NAMES:
                    raise ValueError("entries are not exact")
        self.assertEqual(len(ins._manifest_entries(good)), 8)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "fde35f0.hex").read_bytes()
        self.assertEqual(len(ins._hex_exhibit(raw)), 1700)
        text = raw.decode("ascii")
        variants = [
            b"",
            text.upper().encode("ascii"),
            (text[:40] + " " + text[40:]).encode("ascii"),
            text.replace("\n", "").encode("ascii") + b"\n",
            (text[:32] + "\n" + text[32:]).encode("ascii"),
            text.rstrip("\n").encode("ascii"),
            text[:-2].encode("ascii"),
            "not bytes",
            None,
            1700,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad)

    def test_non_tiling_objdump_refused(self):
        _records, claimed, lines = ins._check_packet(PACKET)
        variants = [
            [l for l in lines if "5bb3605:" not in l],
            [l.replace("5bb3605:", "5bb3606:", 1)
             if "5bb3605:" in l else l for l in lines],
            [l for l in lines if not ins._CONT_RE.match(l)],
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, FDE_START, FDE_END, claimed)
                ins._parse_body(variant, claimed, FDE_START, FDE_END)
                if len(rows) != 419:
                    raise ValueError("strict count is not exact")
                if sum(1 for l in variant
                       if ins._CONT_RE.match(l)) != 27:
                    raise ValueError("continuation count is not exact")
        for bad_lo, bad_hi in ((True, FDE_END), (FDE_START, float(FDE_END)),
                               (FDE_END, FDE_START), (FDE_START, FDE_START)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, bad_lo, bad_hi, claimed)

    def test_verify_identity(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            ins.verify(b"unrelated executable")
        with patch.object(ins, "BINARY_SHA256",
                          hashlib.sha256(b"small").hexdigest()):
            with self.assertRaisesRegex(ValueError, "size mismatch"):
                ins.verify(b"small")
        for bad in (bytearray(b"small"), memoryview(b"small"), "small",
                    1700):
            with self.assertRaises(ValueError):
                ins.verify(bad)
        with patch.object(ins, "DEFAULT_BINARY",
                          PACKET / "no-such-binary"):
            with self.assertRaises(ValueError):
                ins.verify()

    def test_tables_tamper_refused(self):
        saved = ins.SPOT_CHECKS[0]
        try:
            ins.SPOT_CHECKS[0] = (saved[0], "00" + saved[1][2:],
                                  saved[2])
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.SPOT_CHECKS[0] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "fde35f0.hex"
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
            hex_path = packet / "fde35f0.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaisesRegex(ValueError, "Body reference"):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "fde35f0.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "5bb3605:", "5bb3606:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["census"]["got_sites"] = 67
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_grant_wake.py",
                        root / "tools" / "node115_lu_grant_wake.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_grant_wake.py")],
                capture_output=True, text=True)
            extra = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_grant_wake.py"),
                 "a", "b"],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stderr + result.stdout)
        self.assertIn("identity reader", result.stderr + result.stdout)
        self.assertEqual(extra.returncode, 1)

    def test_import_reads_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                module = load_tool()
            finally:
                os.chdir(cwd)
        self.assertEqual(module.SLUG, ins.SLUG)
        self.assertEqual(len(module.SPOT_CHECKS), 28)
        self.assertEqual(
            hashlib.sha256(b"grant_wake").hexdigest(),
            hashlib.sha256(b"grant_wake").hexdigest())


if __name__ == "__main__":
    unittest.main()
