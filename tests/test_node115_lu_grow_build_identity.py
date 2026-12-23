#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_grow_build.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
re-spelled hex).
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-grow-build"
COUNTS = {"grow": 94, "build": 292, "iter": 93, "drain": 121,
          "sort_small": 50, "sort_large_wrap": 74}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_grow_build",
        ROOT / "tools" / "node115_lu_grow_build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 5155ec0:\t41 57                \tpush   r15"


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", rela=b"", machine=62):
    names = ["", ".text", ".eh_frame", ".rela.dyn", ".rodata",
             ".shstrtab"]
    shstr = b""
    offsets = {}
    for name in names:
        offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    data = bytearray(0x3000)
    data[0x1800:0x1800 + len(eh)] = eh
    data[0x1900:0x1900 + len(rela)] = rela
    data[0x1D00:0x1D00 + len(shstr)] = shstr
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    data[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 0, 0x1E00, 0,
        64, 0, 0, 64, len(names), len(names) - 1)
    secs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (offsets[".text"], 1, 6, 0x2000, 0x1000, 0x100, 0, 0, 16, 0),
        (offsets[".eh_frame"], 1, 2, 0x401800, 0x1800, len(eh),
         0, 0, 8, 0),
        (offsets[".rela.dyn"], 4, 2, 0x401900, 0x1900, len(rela),
         0, 0, 8, 24),
        (offsets[".rodata"], 1, 2, 0x1A00, 0x1A00, 0x100, 0, 0, 8, 0),
        (offsets[".shstrtab"], 3, 0, 0, 0x1D00, len(shstr),
         0, 0, 1, 0),
    ]
    for i, sec in enumerate(secs):
        data[0x1E00 + i * 64:0x1E00 + (i + 1) * 64] = struct.pack(
            "<IIQQQQIIQQ", *sec)
    return bytes(data)


def synthetic_eh_frame():
    cie_body = bytes([1]) + b"zR\x00" + bytes([4, 0x78, 16, 1, 0x1B])
    cie_len = 4 + len(cie_body)
    cie_len += -cie_len % 4
    cie = struct.pack("<II", cie_len, 0) + cie_body
    cie += b"\x00" * (4 + cie_len - len(cie))
    out = cie
    for name in ins.FDE_NAMES:
        start, end = ins.FDES[name][0], ins.FDES[name][1]
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["task"], "RE-001-node115-lu-grow-build")
        for name in ins.FDE_NAMES:
            start, end = ins.FDES[name][0], ins.FDES[name][1]
            self.assertEqual(rec[name]["start"], hex(start), name)
            self.assertEqual(rec[name]["end"], hex(end), name)
            self.assertEqual(rec[name]["bytes"], end - start, name)
            self.assertEqual(rec[name]["instructions"], COUNTS[name],
                             name)
        self.assertEqual(
            [len(rec["direct_e8_callers"][k]) for k in
             ("grow", "build", "iter", "drain", "sort_small",
              "redistribute_left", "sort_inner")],
            [1, 2, 1, 1, 3, 3, 2])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 18)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins.check_manifest(), 18)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.FDE_NAMES))

    def test_packet_exhibits_recompute(self):
        total_b = total_lines = 0
        for name in ins.FDE_NAMES:
            start, end, ret, full_sha, body_sha = ins.FDES[name]
            lines = ins.objdump_lines(start, end)
            self.assertIs(type(lines), list, name)
            self.assertEqual(
                ins.strict_count(PACKET / (name + ".objdump.txt")),
                COUNTS[name], name)
            self.assertEqual(
                lines, (PACKET / (name + ".objdump.txt"))
                .read_text(encoding="utf-8").splitlines(), name)
            claimed = ins._hex_bytes(
                (PACKET / (name + ".hex")).read_bytes(), name)
            self.assertEqual(len(claimed), end - start, name)
            self.assertEqual(hashlib.sha256(claimed).hexdigest(),
                             full_sha, name)
            if body_sha:
                self.assertEqual(
                    hashlib.sha256(claimed[:ret + 1 - start]).hexdigest(),
                    body_sha, name)
            rows = ins._exhibit_tuples(lines, start, end, claimed)
            self.assertEqual(len(rows), COUNTS[name], name)
            for addr_text, byte_text, _mn, _op in rows:
                addr = int(addr_text, 16)
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                self.assertEqual(
                    claimed[addr - start:addr - start + len(shown)],
                    shown, name)
            calls, jumps, rets = ins._parse_body(lines, claimed,
                                                 start, end)
            self.assertEqual(rets, list(ins.RET_SITES[name]), name)
            self.assertEqual(
                calls,
                sorted([s for s, _t in ins.DIRECT_CALLS[name]]
                       + [s for s, _t in ins.GOT_CALLS[name]]), name)
            self.assertEqual(len(jumps), ins.JUMP_COUNTS[name], name)
            self.assertTrue(all(start <= t < end for _s, t in jumps),
                            name)
            parsed = ins.parse_objdump(PACKET / (name + ".objdump.txt"))
            self.assertEqual(len(parsed), COUNTS[name], name)
            self.assertEqual(parsed[0][0], start, name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (3009, 724))

    def test_pinned_and_call_tables_recompute(self):
        claimed = {name: ins._hex_bytes(
            (PACKET / (name + ".hex")).read_bytes(), name)
            for name in ins.FDE_NAMES}
        for addr, hexs in ins.BYTE_CHECKS:
            want = bytes.fromhex(hexs)
            inside = [n for n in ins.FDE_NAMES
                      if ins.FDES[n][0] <= addr
                      and addr + len(want) <= ins.FDES[n][1]]
            if inside:
                name = inside[0]
                self.assertEqual(
                    claimed[name][addr - ins.FDES[name][0]:
                                  addr - ins.FDES[name][0] + len(want)],
                    want, hex(addr))
        for name, table in ins.DIRECT_CALLS.items():
            start = ins.FDES[name][0]
            for site, target in table:
                shown = claimed[name][site - start:site - start + 5]
                self.assertEqual(shown[0], 0xE8, hex(site))
                self.assertEqual(
                    site + 5 + struct.unpack("<i", shown[1:5])[0],
                    target, hex(site))
        for name, table in ins.GOT_CALLS.items():
            start = ins.FDES[name][0]
            for site, slot in table:
                shown = claimed[name][site - start:site - start + 6]
                self.assertEqual(shown[:2], b"\xff\x15", hex(site))
                self.assertEqual(
                    site + 6 + struct.unpack("<i", shown[2:6])[0],
                    slot, hex(site))
                self.assertIn(slot, ins.GOT_CHECKS, hex(site))
        # Recorded E8 caller bytes agree with the displacement table.
        rec = packet_records()
        for entries in rec["direct_e8_callers"].values():
            for entry in entries:
                site = int(entry["address"], 16)
                raw = bytes.fromhex(entry["bytes"])
                self.assertEqual(raw[0], 0xE8)
                self.assertEqual(
                    site + 5 + struct.unpack("<i", raw[1:5])[0],
                    ins.E8_CALLERS[site], entry["address"])

    def test_records_reader_tamper(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":Infinity}', b'{"a":false}', b'{"a":3.0}',
                    b'{"a":null}', b'[1,2]', b'{"a":1} trailing'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._read_records(raw)
        self.assertEqual(ins._read_records(b'{"a":3}'), {"a": 3})
        rec = packet_records()
        for mutate in (
                lambda r: r["grow"].__setitem__("start", "0x5155ec1"),
                lambda r: r["build"].__setitem__("end", "0X4CBDCB0"),
                lambda r: r["build"].__setitem__("bytes", 1408.0),
                lambda r: r["iter"].__setitem__("bytes", True),
                lambda r: r["drain"].__setitem__("nops", None),
                lambda r: r["direct_e8_callers"]["grow"][0]
                .__setitem__("address", "0x4dcd0bc"),
                lambda r: r["got_sites_for_claimed_bodies"]
                .__setitem__("grow", 1),
                lambda r: r["panics"][0].__setitem__("line", 368),
                lambda r: r["binary"].__setitem__("size", True),
                lambda r: r.__setitem__("task", "RE-001-x"),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("grow")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"grow": [{1: "x", "start": "0x5155ec0"}]},
                    {"outer": {"a": 1, 2: "b"}}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)
                with self.assertRaises(ValueError):
                    ins._json_value(bad, "records", True,
                                    frozenset(), 0)
                with self.assertRaises(ValueError):
                    ins._exact_keys(bad, ["a", "b"], "table")
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("grow.hex", "../grow.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 18)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "grow.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "grow.hex")
        self.assertEqual(len(claimed), 403)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    (text[:8] + " " + text[8:]).encode(),
                    (text[:64] + "\n" + text[64:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-2].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "grow.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "grow.hex")

    def test_insn_line_identity(self):
        self.assertEqual(ins.mnemonic(GOOD), "push")
        self.assertEqual(ins.addr_of(GOOD), 0x5155EC0)
        self.assertIsNone(ins.mnemonic(""))
        self.assertIsNone(ins.jump_target(GOOD))
        jump = " 5155f06:\t0f 85 c9 00 00 00    \tjne    5155fde <x>"
        self.assertEqual(ins.jump_target(jump), 0x5155FDE)
        for bad in ("5155ec0: 41 57 push r15",
                    " 05155ec0:\t41 57\tpush   r15",
                    " 5155EC0:\t41 57\tpush   r15",
                    " 5155ec0:\t41 57\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.mnemonic(bad)

    def test_objdump_range_identity(self):
        for lo, hi in ((True, 0x5156053), (0x5155EC0, float(0x5156053)),
                       ("0x5155ec0", 0x5156053)):
            with self.assertRaises(TypeError):
                ins.objdump_lines(lo, hi)
        for lo, hi in ((0x5156053, 0x5155EC0), (0x5155EC0, 0x5155EC0),
                       (0x5155EC0, 0x5156054), (0x1000, 0x2000)):
            with self.assertRaises(ValueError):
                ins.objdump_lines(lo, hi)
        self.assertEqual(len(ins.objdump_lines(0x5155EC0, 0x5156053)),
                         len((PACKET / "grow.objdump.txt")
                             .read_text().splitlines()))

    def test_entry_point_identity(self):
        data = bytes(range(256)) * 40
        self.assertEqual(ins.txt(0x1000, 4, data), data[:4])
        self.assertEqual(ins.dr(0x2000, 4, data), data[:4])
        for fn, base in ((ins.txt, 0x1000), (ins.dr, 0x2000)):
            for bad in ((True, 4), (base, True), (float(base), 4),
                        (base, "4"), (base, None)):
                with self.assertRaises(TypeError):
                    fn(bad[0], bad[1], data)
            for bad in ((0, 4), (base - 1, 4), (base, -1)):
                with self.assertRaises(ValueError):
                    fn(bad[0], bad[1], data)
        for bad in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                ins.fail(bad)
        with self.assertRaisesRegex(AssertionError, "checked fact"):
            ins.fail("checked fact")
        self.assertEqual(ins.off(0x5155EC0), 0x5155EC0 - 0x1000)
        for bad in (True, float(0x5155EC0), "0x5155ec0"):
            with self.assertRaises(TypeError):
                ins.off(bad)
        with self.assertRaises(ValueError):
            ins.off(0xFFF)
        # rel32_call over a synthetic image.
        site = 0x5155EE9
        image = bytearray(site)
        image[site - 0x1000:site - 0x1000 + 5] = bytes.fromhex(
            "e8 02 98 a4 00")
        self.assertEqual(ins.rel32_call(site, bytes(image)), 0x5B9F6F0)
        image[site - 0x1000] = 0x90
        self.assertIsNone(ins.rel32_call(site, bytes(image)))
        for bad in (True, float(site), "x"):
            with self.assertRaises(ValueError):
                ins.rel32_call(bad, bytes(image))
        with self.assertRaises(ValueError):
            ins.rel32_call(site, b"\xe8\x00")

    def test_metaclass_eq_identity(self):
        class LyingMeta(type):
            def __eq__(cls, other):
                return True
            __hash__ = type.__hash__

        class Foreign(metaclass=LyingMeta):
            pass

        with self.assertRaises(ValueError):
            ins._data(Foreign(), "data")
        with self.assertRaises(ValueError):
            ins._hex_bytes(Foreign(), "hex exhibit")

    def test_elf_and_eh_frame_identity(self):
        eh = synthetic_eh_frame()
        rela = struct.pack("<QQq", 0x64DF480, 8, 0x6355830)
        data = synthetic_elf(eh=eh, rela=rela)
        sections = ins._sections(data)
        self.assertEqual(sections[".text"][:3], (0x2000, 0x1000, 0x100))
        self.assertEqual(ins.parse_sections(data)[".rela.dyn"],
                         (0x401900, 0x1900, 24))
        fdes = ins.parse_eh_frame(eh, 0x401800)
        for name in ins.FDE_NAMES:
            self.assertIn((ins.FDES[name][0], ins.FDES[name][1]), fdes)
        self.assertEqual(ins._reloc_addends(data),
                         {0x64DF480: "6355830"})
        self.assertEqual(ins.parse_rela_relative(data),
                         {0x64DF480: 0x6355830})
        dup = synthetic_elf(rela=rela + rela)
        with self.assertRaises(ValueError):
            ins._reloc_addends(dup)
        with self.assertRaises(ValueError):
            ins.parse_rela_relative(dup)
        for bad in (b"", b"\x7fELF", synthetic_elf(machine=3),
                    data[:0x1E00]):
            with self.assertRaises(ValueError):
                ins._sections(bad)
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(eh[:-4] + b"\x01\x00\x00\x00", 0x401800)
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(struct.pack("<IIiI", 12, 999, 0, 16),
                               0x401800)

    def test_read_file_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.hex"
            target.write_bytes(b"abcd\n")
            link = Path(tmp) / "link.hex"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symlinks unavailable")
            self.assertEqual(ins._read_file(target), b"abcd\n")
            with self.assertRaises(ValueError):
                ins._read_file(link)
            with self.assertRaises(ValueError):
                ins.strict_count(link)
            with self.assertRaises(ValueError):
                ins.parse_objdump(link)
            with self.assertRaises(ValueError):
                ins._read_file(Path(tmp) / "missing")

    def test_tables_identity(self):
        ins._validate_tables()
        saved = ins.JUMP_COUNTS["grow"]
        try:
            ins.JUMP_COUNTS["grow"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.JUMP_COUNTS["grow"] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved

    def test_exhibit_tiling_identity(self):
        start, end = ins.FDES["grow"][0], ins.FDES["grow"][1]
        claimed = ins._hex_bytes((PACKET / "grow.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 94)
        insn = [i for i, line in enumerate(lines)
                if ins.parse_line(line) is not None]
        for mutate in (
                lambda ls: ls.__delitem__(insn[5]),
                lambda ls: ls.__setitem__(insn[5], ls[insn[4]]),
                lambda ls: ls.__setitem__(
                    insn[5], ls[insn[5]].replace("5155", "5156", 1)),
                lambda ls: ls.append("garbage")):
            bad = list(lines)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(bad, start, end, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, start, end, claimed[:-1])
        with self.assertRaises(ValueError):
            ins._exhibit_tuples("not lines", start, end, claimed)

    def test_body_identity(self):
        start, end = ins.FDES["grow"][0], ins.FDES["grow"][1]
        claimed = ins._hex_bytes((PACKET / "grow.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets),
                         (9, 10, [0x5155FDD]))
        bad = [line.replace("5b9f6f0", "5b9f6f1", 1)
               if "5155ee9" in line else line for line in lines]
        with self.assertRaises(ValueError):
            ins._parse_body(bad, claimed, start, end)
        with self.assertRaises(ValueError):
            ins._parse_body(lines, claimed, end, start)
        with self.assertRaises(ValueError):
            ins._parse_body([], claimed, start, end)

    def test_main_fail_closed_without_binary(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(AssertionError):
                ins.main()

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            records, _exhibits = ins._check_packet(packet)
            self.assertEqual(records["task"],
                             "RE-001-node115-lu-grow-build")
            hex_path = packet / "grow.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            obj = packet / "build.objdump.txt"
            lines = obj.read_text().splitlines()
            obj.write_text("\n".join(lines[:-1]) + "\n")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_import_mutates_nothing(self):
        env_before = dict(os.environ)
        path_before = list(sys.path)
        load_tool()
        self.assertEqual(dict(os.environ), env_before)
        self.assertEqual(list(sys.path), path_before)

    def test_records_json_roundtrip_spelling(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(json.loads(raw), rec)
        self.assertEqual(ins._validate_records(rec)["binary"]["size"],
                         105896032)


if __name__ == "__main__":
    unittest.main()
