#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_wait_helper.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
re-spelled hex, int-aliased claimed ranges).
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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-wait-helper"
COUNTS = {"wt_entry": 16, "wt_spin": 18, "wt_slow": 22,
          "wt_acct": 21, "wt_exit": 7}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_wait_helper",
        ROOT / "tools" / "node115_lu_wait_helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = "63bf6a5:\t48 8d 05 84 20 15 00 \tlea    0x152084(%rip),%rax        # 6511730 <x>"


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
    for start, end in (ins.FDE, ins.NEXT_FDE):
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["census"]["e8_to_wait_helper_count"], 474)
        self.assertEqual(rec["census"]["e8_to_wait_helper_includes"],
                         ["0x63b92e3", "0x63b92fb"])
        self.assertEqual(rec["fde"],
                         ["0x63bf680", "0x63bf7ee"])
        self.assertEqual(rec["census"]["rela_dyn_entries"], 60723)
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 16)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins._check_manifest(), 16)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.EXHIBIT_NAMES))
        self.assertEqual(records["exhibits"]["wt_entry"]["bytes"], 55)

    def test_packet_exhibits_recompute(self):
        total_b = total_lines = 0
        for name in ins.EXHIBIT_NAMES:
            start, end, strict, sha = ins.EXHIBITS[name]
            lines = ins.objdump_lines(start, end)
            self.assertIs(type(lines), list, name)
            self.assertEqual(len(ins._instruction_addrs(lines)),
                             COUNTS[name], name)
            self.assertEqual(
                lines, (PACKET / (name + ".objdump.txt"))
                .read_text(encoding="utf-8").splitlines(), name)
            claimed = ins._hex_bytes(
                (PACKET / (name + ".hex")).read_bytes(), name)
            self.assertEqual(len(claimed), end - start, name)
            self.assertEqual(hashlib.sha256(claimed).hexdigest(),
                             sha, name)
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
                calls, list(ins.CALLS[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (329, 84))

    def test_call_tables_recompute(self):
        claimed = {name: ins._hex_bytes(
            (PACKET / (name + ".hex")).read_bytes(), name)
            for name in ins.EXHIBIT_NAMES}
        for name, table in ins.DIRECT_CALLS.items():
            start = ins.EXHIBITS[name][0]
            for site, target in table:
                shown = claimed[name][site - start:site - start + 5]
                self.assertEqual(shown[0], 0xE8, hex(site))
                self.assertEqual(
                    site + 5 + struct.unpack("<i", shown[1:5])[0],
                    target, hex(site))
        self.assertEqual(
            [t for table in ins.DIRECT_CALLS.values()
             for _s, t in table].count(0x63F17B0), 2)
        self.assertEqual(sum(len(t) for t in ins.CALLS.values()), 12)
        self.assertEqual(ins.RIP_CHECKS[0][1], 0x6511730)

    def test_census_recompute_synthetic(self):
        saved = ins.CENSUS_OFF
        try:
            ins.CENSUS_OFF = (0x1000, 0x2000)
            raw = bytearray(0x2000)
            # E8 at file 0x1100 (va 0x2100) -> the helper.
            rel = ins.LO - (0x2100 + 5)
            raw[0x1100] = 0xE8
            raw[0x1101:0x1105] = struct.pack("<i", rel)
            # E9 decoy to elsewhere, LEA rip -> helper at 0x1200.
            raw[0x1180] = 0xE9
            raw[0x1200:0x1203] = bytes([0x48, 0x8D, 0x05])
            disp = ins.LO - (0x2200 + 7)
            raw[0x1203:0x1207] = struct.pack("<i", disp)
            e8, e9, lea = ins._census(bytes(raw))
            self.assertEqual(e8, [0x2100])
            self.assertEqual(e9, [])
            self.assertEqual(lea, [0x2200])
            with self.assertRaises(ValueError):
                ins._census(b"\xe8\x00")
        finally:
            ins.CENSUS_OFF = saved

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
                lambda r: r["census"].__setitem__(
                    "e8_to_wait_helper_count", 473),
                lambda r: r["census"].__setitem__("rela_dyn_entries", 60723.0),
                lambda r: r.__setitem__("fde_bytes", True),
                lambda r: r["census"].__setitem__(
                    "rela_dyn_addend_hits", None),
                lambda r: r["exhibits"]["wt_entry"].__setitem__(
                    "strict", 17),
                lambda r: r["function"].__setitem__("ret_sites", []),
                lambda r: r.__setitem__("binary_bytes", True),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("census")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"census": [{1: "x", "fde": "0x63bf680"}]},
                    {"outer": {"a": 1, 2: "b"}}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)
                with self.assertRaises(ValueError):
                    ins._json_value(bad, "records", True,
                                    frozenset(), 0)
                with self.assertRaises(ValueError):
                    ins._exact_keys(bad, ["a", "b"], "table")
                with self.assertRaises(ValueError):
                    ins._ranges_from(bad, [])
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")

    def test_ranges_from_identity(self):
        out = []
        ins._ranges_from(
            {"exhibits": {"wt_entry": {"range": ["0x63bf680",
                                                 "0x63bf6b7"]}},
             "fde": ["0x63bf680", "0x63bf7ee"],
             "helper": {"fde": ["0x63bf680", "0x63bf7ee"]}}, out)
        # Nested cited-only fde pairs claim nothing, as before.
        self.assertEqual(sorted(out), [(0x63BF680, 0x63BF6B7),
                                       (0x63BF680, 0x63BF7EE)])
        # An int must not alias a hex address through int(v, 16).
        out = []
        ins._ranges_from({"fde": [0x63BF680, 0x63BF7EE]}, out)
        ins._ranges_from({"fde": ["63bf680", "63bf7ee"]}, out)
        self.assertEqual(out, [])
        with self.assertRaises(ValueError):
            ins._ranges_from({"fde": ["0x63bf7ee", "0x63bf680"]}, [])
        with self.assertRaises(ValueError):
            ins._ranges_from("0x63bf680..0x63bf7ee", [])
        with self.assertRaises(TypeError):
            ins._ranges_from({}, ())
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins._ranges_from(cyclic, [])

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("wt_entry.hex", "../wt_entry.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 16)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "wt_entry.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "wt_entry.hex")
        self.assertEqual(len(claimed), 55)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    " ".join(text[i:i + 2] for i in range(0, len(text) - 1, 2)).encode(),
                    (text[:24] + "\n" + text[24:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-4].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "wt_entry.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "wt_entry.hex")

    def test_insn_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "63bf6a5")
        self.assertEqual(parsed[2], "lea")
        self.assertIsNone(ins._parse_line(""))
        for bad in ("63bf6a5: 48 8d 05 lea",
                    "063bf6a5:\t48 8d 05\tlea",
                    "63BF6A5:\t48 8d 05\tlea",
                    "63bf6a5:\t48 8d 05\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_objdump_range_identity(self):
        for lo, hi in ((True, 0x63BF6B7), (0x63BF680, float(0x63BF6B7)),
                       ("0x63bf680", 0x63BF6B7)):
            with self.assertRaises(TypeError):
                ins.objdump_lines(lo, hi)
        for lo, hi in ((0x63BF6B7, 0x63BF680), (0x63BF680, 0x63BF680),
                       (0x63BF680, 0x63BF6B8), (0x1000, 0x2000),
                       (0x63BF680, 0x63BF7EE)):
            with self.assertRaises(ValueError):
                ins.objdump_lines(lo, hi)
        self.assertEqual(len(ins.objdump_lines(0x63BF680, 0x63BF6B7)),
                         16)

    def test_entry_point_identity(self):
        self.assertEqual(ins.off(0x63BF680), 0x63BF680 - 0x1000)
        for bad in (True, float(0x63BF680), "0x63bf680"):
            with self.assertRaises(TypeError):
                ins.off(bad)
        with self.assertRaises(ValueError):
            ins.off(0xFFF)
        # check() exact shape, as merged.
        ins.failures.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            ins.check("fact", True)
            ins.check("fact", True, 123)
            self.assertEqual(ins.failures, [])
            ins.check("fact", False, "detail")
            self.assertEqual(ins.failures, ["fact"])
            for cond in (1, 0, "false", "", None, [1]):
                with self.assertRaisesRegex(TypeError, "exact bool"):
                    ins.check("fact", cond)
            for bad_name in (123, b"fact", None):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check(bad_name, True)
        ins.failures.clear()
        # collect_ranges over exact packet records.
        got = ins.collect_ranges(PACKET / "records.json")
        self.assertIn((0x63BF680, 0x63BF7EE), got)
        self.assertIn((0x63BF680, 0x63BF6B7), got)
        for bad in (123, None, ["records.json"]):
            with self.assertRaises(ValueError):
                ins.collect_ranges(bad)
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "records.json"
            bad.write_text('{"fde": [1048576, 1048577]}')
            self.assertEqual(ins.collect_ranges(bad), [])
            bad.write_text('{"fde": ["0x10", "0x0f"]}')
            with self.assertRaises(ValueError):
                ins.collect_ranges(bad)
            bad.write_text('not json')
            with self.assertRaises(ValueError):
                ins.collect_ranges(bad)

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
        self.assertEqual(sections[".rela.dyn"][:3],
                         (0x401900, 0x1900, 24))
        fdes = ins._parse_eh_frame(eh, 0x401800)
        for rng in (ins.FDE, ins.NEXT_FDE):
            self.assertIn(rng, fdes)
        self.assertEqual(ins._reloc_addends(data),
                         {0x64DF480: "6355830"})
        dup = synthetic_elf(rela=rela + rela)
        with self.assertRaises(ValueError):
            ins._reloc_addends(dup)
        for bad in (b"", b"\x7fELF", synthetic_elf(machine=3),
                    data[:0x1E00]):
            with self.assertRaises(ValueError):
                ins._sections(bad)
        with self.assertRaises(ValueError):
            ins._parse_eh_frame(eh[:-4] + b"\x01\x00\x00\x00", 0x401800)
        with self.assertRaises(ValueError):
            ins._parse_eh_frame(struct.pack("<IIiI", 12, 999, 0, 16),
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
                ins._read_file(Path(tmp) / "missing")

    def test_tables_identity(self):
        ins._validate_tables()
        saved = ins.NOP_COUNTS["wt_spin"]
        try:
            ins.NOP_COUNTS["wt_spin"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.NOP_COUNTS["wt_spin"] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved

    def test_exhibit_tiling_identity(self):
        start, end = ins.EXHIBITS["wt_entry"][0], ins.EXHIBITS["wt_entry"][1]
        claimed = ins._hex_bytes((PACKET / "wt_entry.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 16)
        for mutate in (
                lambda ls: ls.__delitem__(0),
                lambda ls: ls.__setitem__(3, ls[2]),
                lambda ls: ls.__setitem__(
                    3, ls[3].replace("63bf", "63c0", 1)),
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
        start, end = ins.EXHIBITS["wt_spin"][0], ins.EXHIBITS["wt_spin"][1]
        lines = ins.objdump_lines(start, end)
        claimed = ins._hex_bytes((PACKET / "wt_spin.hex").read_bytes())
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets), (1, 3, []))
        bad = [line.replace("63f17b0", "63f17b1", 1)
               if "63bf6ee" in line else line for line in lines]
        with self.assertRaises(ValueError):
            ins._parse_body(bad, claimed, start, end)
        with self.assertRaises(ValueError):
            ins._parse_body(lines, claimed, end, start)
        with self.assertRaises(ValueError):
            ins._parse_body([], claimed, start, end)

    def test_main_fail_closed_without_binary(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                ins.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("FAIL: identity reader", out.getvalue())
        self.assertTrue(ins.failures)
        ins.failures.clear()

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            records, _exhibits = ins._check_packet(packet)
            self.assertEqual(records["census"]["e8_to_wait_helper_count"], 474)
            hex_path = packet / "wt_entry.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            obj = packet / "wt_spin.objdump.txt"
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
        self.assertEqual(ins._validate_records(rec)["binary_bytes"],
                         105896032)


if __name__ == "__main__":
    unittest.main()
