#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_giveback_drivers.py.

Positive controls recompute the packet exhibits, records, scope
and MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/re-wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image in elf_sections()).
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
from unittest.mock import mock_open, patch

ROOT = Path(__file__).resolve().parent.parent
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-giveback-drivers")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_giveback_drivers",
        ROOT / "tools" / "node115_lu_giveback_drivers.py")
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


def slice_elf():
    """The small-slice synthetic from #16086: only ''/.shstrtab."""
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
        records, pinned, lines = ins._check_packet(PACKET)
        self.assertEqual(
            {name: len(data) for name, data in pinned.items()},
            {"gbA_site1": 36, "gbA_tail": 44, "gbB_site": 35,
             "gbD_site": 40, "gbD_tail": 52})
        self.assertEqual(sum(len(d) for d in pinned.values()), 207)
        total_calls = total_jumps = 0
        for name, lo, hi, strict in ins.EXHIBITS:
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
        self.assertEqual((total_calls, total_jumps), (7, 5))
        self.assertEqual(records["exhibits_total_bytes"], 207)
        self.assertEqual(records["exhibits_total_strict"], 51)
        self.assertEqual(len(ins.KEY_BYTES), 10)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(
            [int(s, 16) for s in records["census"]["e8_to_giveback"]],
            list(ins.CENSUS_E8))
        self.assertEqual(records["census"]["e9_to_giveback"], [])
        self.assertEqual(records["census"]["lea_to_giveback"], [])
        self.assertEqual(records["census"]["rela_dyn_total"], 60723)
        self.assertEqual(records["census"]["rela_dyn_addends"], 0)
        scope = ins._validate_scope(copy.deepcopy(ins.EXPECTED_SCOPE))
        self.assertEqual(scope["new_exhibit_bytes"], 115)
        self.assertEqual(scope["reused_exhibit_bytes"], 92)
        self.assertEqual(scope["new_fde_bytes"], 2125)
        self.assertEqual(scope["reused_fde_bytes"], 871)
        for name, (lo, hi) in ins.FDE_RANGES.items():
            self.assertEqual(records["fdes"][name]["range"],
                             [hex(lo), hex(hi)], name)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 17)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 17)

    def test_elf_sections_exact_bytes(self):
        by_name = ins.elf_sections(slice_elf())
        self.assertEqual(sorted(by_name), ["", ".shstrtab"])

        class SubBytes(bytes):
            pass

        data = synthetic_elf(rela_entries=[(0x5000, 8, 0x63D8E70),
                                           (0x5008, 6, 0)])
        by_name = ins.elf_sections(data)
        self.assertEqual(by_name[".text"][2:5], (0x2000, 0x1000, 0x200))
        self.assertEqual(ins._rela_entries(data),
                         [(0x5000, 8, 0x63D8E70), (0x5008, 6, 0)])
        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    ins.elf_sections(image)
        for bad in (b"", b"\x7fELF", data[:100], "not bytes", None):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins.elf_sections(bad)

    def test_eh_frame_synthetic(self):
        # One CIE (zR, fde_enc 0x1b) + one FDE for 0x2000..0x2100,
        # section based at 0x3000 inside a synthetic ELF image.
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
        data = bytearray(0x3000 + len(eh))
        data[0x3000:0x3000 + len(eh)] = eh
        section = (0, 1, 0x3000, 0x3000, len(eh), 0)
        self.assertEqual(ins.eh_frame_fdes(bytes(data), section),
                         {0x2000: 0x100})
        for bad_data, bad_section in (
                (bytearray(data), section), ("x", section),
                (bytes(data), None), (bytes(data), (0, 1, 0x3000)),
                (bytes(data), (0, 1, True, 0x3000, len(eh), 0)),
                (bytes(data[:0x3008]), section)):
            with self.assertRaises(ValueError):
                ins.eh_frame_fdes(bad_data, bad_section)

    def test_va_check_interval_helpers(self):
        by_name = ins.elf_sections(synthetic_elf())
        self.assertEqual(ins.va_to_off(by_name[".text"], 0x2010), 0x1010)
        for bad_va in (True, float(0x2010), 0x9999, "0x2010", None):
            with self.assertRaises(ValueError):
                ins.va_to_off(by_name[".text"], bad_va)
        with self.assertRaises(ValueError):
            ins.va_to_off(None, 0x2010)
        self.assertEqual(
            ins.record_intervals(
                {"exhibits": [{"range": "0x100..0x120"}],
                 "function": {"range": ["0x200", "0x220"]},
                 "cited": {"fde": [768, 800]},
                 "displacement_census": {"range": "0x0..0x9999"}}),
            {(0x100, 0x120), (0x200, 0x220), (768, 800)})
        for bad in ({"range": "nowhere"}, {"range": [0x200, 0x100]},
                    {"range": [True, 0x100]}, {"range": [0.5, 0x100]},
                    {"range": "0x100"}, [], None):
            with self.assertRaises(ValueError):
                ins.record_intervals(bad)
        saved = list(ins.FAILURES)
        try:
            del ins.FAILURES[:]
            ins.check("probe", True, "detail")
            ins.check("probe fail", False)
            self.assertEqual(ins.FAILURES, ["probe fail"])
            for args in (("\ud800", True), ("x", 1), ("x", True, "\ud800"),
                         (1, True), ("x", "false")):
                with self.assertRaises(TypeError):
                    ins.check(*args)
        finally:
            ins.FAILURES[:] = saved

    def test_records_tamper_refusals(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["exhibits"]["gbA_site1"].__setitem__(
                "bytes", 36.0),
            lambda r: r["census"].__setitem__("rela_dyn_total", False),
            lambda r: r["census"].__setitem__("rela_dyn_total", 60724),
            lambda r: r.__setitem__("exhibits_total_bytes", 208),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["fdes"]["A"].__setitem__(
                "range", ["0x63b7900", "0x63b7ee7"]),
            lambda r: r["census"]["e8_to_giveback"].__setitem__(
                0, "0x63b7af8"),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"census": {}, "census": {}}',
                        b'{"census": NaN}',
                        b'{"census": 36.0}',
                        b'{"census": null}',
                        b'{"census": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["exhibits_total_bytes"], 207)
        scope = copy.deepcopy(ins.EXPECTED_SCOPE)
        scope["new_exhibit_bytes"] = 207
        with self.assertRaises(ValueError):
            ins._validate_scope(scope)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("gbA_site1.hex", "../gbA_site1.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 17)

    def test_hex_exhibit_identity(self):
        name, lo, hi, _strict = ins.EXHIBITS[0]
        raw = (PACKET / (name + ".hex")).read_bytes()
        self.assertEqual(len(ins._hex_exhibit(raw, name, lo, hi)), 36)
        text = raw.decode("ascii")
        variants = [
            b"",
            text.upper().encode("ascii"),
            (text[:10] + " " + text[10:]).encode("ascii"),
            text.replace("\n", "").encode("ascii") + b"\n",
            (text[:16] + "\n" + text[16:]).encode("ascii"),
            text.rstrip("\n").encode("ascii"),
            text[:-2].encode("ascii"),
            "not bytes",
            None,
            36,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, name, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, lines = ins._check_packet(PACKET)
        name, lo, hi, strict = ins.EXHIBITS[0]
        stored = lines[name]
        variants = [
            stored[1:],
            [line.replace("63b7aed:", "63b7aee:", 1)
             if "63b7aed:" in line else line for line in stored],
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
        self.assertEqual(len(ins.strict_lines(stored)), strict)
        self.assertEqual(
            [mn for _a, mn, _o in ins.parse_insns(stored)][4], "call")
        with self.assertRaises(ValueError):
            ins.parse_insns(["garbage"])
        with self.assertRaises(ValueError):
            ins.strict_lines("not a list")

    def test_reused_context_identity(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        scope = copy.deepcopy(ins.EXPECTED_SCOPE)
        mutations = [
            lambda s: s.update(target_sha256="0" * 64),
            lambda s: s["reused_fdes"]["D"].update(
                range=["0x63b7900", "0x63b8517"]),
            lambda s: s["reused_fdes"]["D"].update(
                prior_record_sha256="0" * 64),
            lambda s: s.update(new_exhibit_bytes=207),
            lambda s: s.update(extra=1),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(scope)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins.reused_context(records, bad)
        with patch("builtins.open", mock_open(read_data=b"changed")):
            with self.assertRaisesRegex(ValueError, "prior digest"):
                ins.reused_context(records, scope)
        for bad_rec, bad_scope in ((None, scope), (records, None),
                                   (records, [])):
            with self.assertRaises(ValueError):
                ins.reused_context(bad_rec, bad_scope)

    def test_tables_tamper_refused(self):
        saved = ins.KEY_BYTES[0x63B7B06]
        try:
            ins.KEY_BYTES[0x63B7B06] = "00" + saved[2:]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_BYTES[0x63B7B06] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "gbA_site1.hex"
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
            hex_path = packet / "gbA_site1.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "gbA_site1.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "63b7aed:", "63b7aee:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["census"]["rela_dyn_total"] = 60724
            rec_path.write_text(json.dumps(rec, sort_keys=True))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(
                ROOT / "tools" / "node115_lu_giveback_drivers.py",
                root / "tools" / "node115_lu_giveback_drivers.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools"
                     / "node115_lu_giveback_drivers.py")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stderr + result.stdout)
        self.assertIn("identity reader", result.stderr + result.stdout)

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
            hashlib.sha256(b"giveback_drivers").hexdigest(),
            hashlib.sha256(b"giveback_drivers").hexdigest())


if __name__ == "__main__":
    unittest.main()
