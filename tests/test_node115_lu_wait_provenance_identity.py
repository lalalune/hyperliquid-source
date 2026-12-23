#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_wait_provenance.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-wait-provenance"
COUNTS = {"pv_loop_calc": 6, "pv_triple": 5, "pv_loop_wait": 4,
          "pv_ptr_load": 3, "pv_ptr_wait": 4, "pv_glob_wait": 4}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_wait_provenance",
        ROOT / "tools" / "node115_lu_wait_provenance.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = "63a6008:\t4d 8b b7 58 34 01 00 \tmov    0x13458(%r15),%r14"


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", machine=62):
    names = ["", ".text", ".eh_frame", ".shstrtab"]
    shstr = b""
    offsets = {}
    for name in names:
        offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    data = bytearray(0x3000)
    data[0x1800:0x1800 + len(eh)] = eh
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
    for start, end in (ins.CITED_FDES + (ins.HELPER_FDE,)
                       + ins.CITED_ONLY_FDES):
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["census"]["e8_to_wait_helper_in_this_fde"], 18)
        self.assertEqual(rec["fde"]["range"], ["0x63a5bf0", "0x63a6470"])
        self.assertEqual(rec["cited_only_not_claimed"]
                         ["packet_251_helper"]["fde"],
                         ["0x63bf680", "0x63bf7ee"])
        self.assertEqual(rec["loop_structure"]["group_count"], 36)
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 18)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins._check_manifest(), 18)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.EXHIBIT_NAMES))
        self.assertEqual(records["exhibits"]["pv_loop_calc"]["bytes"], 24)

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
                calls, [s for s, _t in ins.DIRECT_CALLS[name]], name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (113, 26))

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
             for _s, t in table].count(ins.HELPER), 3)
        self.assertEqual(ins.REL32_CHECKS[0],
                         (0x63A610A, ins.HELPER, "pv_loop_wait call"))
        self.assertEqual([t for _s, t, _l in ins.REL32_CHECKS]
                         .count(ins.TRYLOCK), 3)

    def test_sites_and_arithmetic_recompute(self):
        rec = packet_records()
        self.assertEqual(rec["census"]["sites"],
                         [hex(s) for s in ins.SITES])
        self.assertEqual(len(ins.SITES), 18)
        verdicts = ins._site_arithmetic(rec)
        self.assertEqual([s for s, _ok in verdicts],
                         [hex(s) for s in ins.SITES])
        self.assertTrue(all(ok for _s, ok in verdicts))
        for mutate in (
                lambda r: r["sites"][1].__setitem__(
                    "mutex", "object+0x28e9"),
                lambda r: r["sites"][0].__setitem__(
                    "triple", "r15+0x28/+0x30/+0x39"),
                lambda r: r["sites"][3].__setitem__(
                    "flag", "ptr+0x89"),
                lambda r: r["sites"][10].__setitem__(
                    "record", "0x6712161"),
                lambda r: r["sites"].__delitem__(0)):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises((ValueError, KeyError)):
                verdicts = ins._site_arithmetic(bad)
                if not all(ok for _s, ok in verdicts):
                    raise ValueError("arithmetic tamper")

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
                    "e8_to_wait_helper_in_this_fde", 17),
                lambda r: r["fde"].__setitem__("bytes", 2176.0),
                lambda r: r["loop_structure"].__setitem__(
                    "group_count", True),
                lambda r: r["object_table"].__setitem__(
                    "element_bytes", None),
                lambda r: r["exhibits"]["pv_triple"].__setitem__(
                    "strict", 6),
                lambda r: r["sites"][0].__setitem__(
                    "site", "0x63a610b"),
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
                    ins.ranges_from(bad, [])
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")

    def test_ranges_from_identity(self):
        out = []
        ins.ranges_from(
            {"exhibits": {"pv_triple": {"range": ["0x63a60a8",
                                                  "0x63a60bc"]}},
             "helper": {"fde": ["0x63bf680", "0x63bf7ee"]},
             "census": {"largest_caller_fde":
                        {"range": ["0x63a5bf0", "0x63a6470"]}},
             "cited_only_not_claimed":
                 {"packet_232_fde": {"fde": ["0x63b8820",
                                             "0x63b8d85"]}}}, out)
        self.assertEqual(sorted(out), [(0x63A60A8, 0x63A60BC),
                                       (0x63BF680, 0x63BF7EE)])
        # An int must not alias a hex address through int(v, 16).
        out = []
        ins.ranges_from({"fde": [0x63BF680, 0x63BF7EE]}, out)
        ins.ranges_from({"fde": ["63bf680", "63bf7ee"]}, out)
        ins.ranges_from({"range": ["0x63a60a8", "0x63a60bc"]},
                        out, meta=True)
        self.assertEqual(out, [])
        with self.assertRaises(ValueError):
            ins.ranges_from({"fde": ["0x63bf7ee", "0x63bf680"]}, [])
        with self.assertRaises(ValueError):
            ins.ranges_from("0x63bf680..0x63bf7ee", [])
        with self.assertRaises(TypeError):
            ins.ranges_from({}, ())
        with self.assertRaises(TypeError):
            ins.ranges_from({}, [], meta=1)
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins.ranges_from(cyclic, [])

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("pv_triple.hex", "../pv_triple.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 18)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "pv_loop_calc.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "pv_loop_calc.hex")
        self.assertEqual(len(claimed), 24)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    text.replace("\n", " \n", 1).encode(),
                    (text[:20] + "\n" + text[20:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-4].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "pv_loop_calc.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "pv_loop_calc.hex")

    def test_insn_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "63a6008")
        self.assertEqual(parsed[2], "mov")
        self.assertIsNone(ins._parse_line(""))
        for bad in ("63a6008: 4d 8b b7 mov",
                    "063a6008:\t4d 8b b7\tmov",
                    "63A6008:\t4d 8b b7\tmov",
                    "63a6008:\t4d 8b b7\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_objdump_range_identity(self):
        for lo, hi in ((True, 0x63A60FB), (0x63A60E3, float(0x63A60FB)),
                       ("0x63a60e3", 0x63A60FB)):
            with self.assertRaises(TypeError):
                ins.objdump_lines(lo, hi)
        for lo, hi in ((0x63A60FB, 0x63A60E3), (0x63A60E3, 0x63A60E3),
                       (0x63A60E3, 0x63A60FC), (0x1000, 0x2000),
                       (0x63A5BF0, 0x63A6470)):
            with self.assertRaises(ValueError):
                ins.objdump_lines(lo, hi)
        self.assertEqual(len(ins.objdump_lines(0x63A60E3, 0x63A60FB)), 6)

    def test_entry_point_identity(self):
        self.assertEqual(ins.off(0x63A60E3), 0x63A60E3 - 0x1000)
        for bad in (True, float(0x63A60E3), "0x63a60e3"):
            with self.assertRaises(TypeError):
                ins.off(bad)
        with self.assertRaises(ValueError):
            ins.off(0xFFF)
        ins.failures.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            ins.check("fact", True)
            ins.check("fact", True, 123)
            self.assertEqual(ins.failures, [])
            ins.check("fact", False, "detail")
            self.assertEqual(ins.failures, ["fact"])
            for cond in (1, 0, "false", "", None, [1]):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check("fact", cond)
            for bad_name in (123, b"fact", None):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check(bad_name, True)
        ins.failures.clear()
        site = 0x63A610A
        image = bytearray(site)
        shown = ins._hex_bytes((PACKET / "pv_loop_wait.hex").read_bytes())
        image[site - 0x1000:site - 0x1000 + 5] = shown[3:8]
        saved = ins._IMAGE
        try:
            ins._IMAGE = bytes(image)
            self.assertTrue(ins.rel32(site, ins.HELPER))
            self.assertFalse(ins.rel32(site, ins.TRYLOCK))
            image[site - 0x1000] = 0x90
            ins._IMAGE = bytes(image)
            self.assertFalse(ins.rel32(site, ins.HELPER))
            for bad in (True, float(site), "x"):
                with self.assertRaises(TypeError):
                    ins.rel32(bad, ins.HELPER)
                with self.assertRaises(TypeError):
                    ins.rel32(site, bad)
            ins._IMAGE = b"\xe8\x00"
            with self.assertRaises(ValueError):
                ins.rel32(site, ins.HELPER)
            ins._IMAGE = None
            with self.assertRaises(ValueError):
                ins.rel32(site, ins.HELPER)
        finally:
            ins._IMAGE = saved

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
        data = synthetic_elf(eh=eh)
        sections = ins._sections(data)
        self.assertEqual(sections[".text"][:3], (0x2000, 0x1000, 0x100))
        fdes = ins._parse_eh_frame(eh, 0x401800)
        for rng in (ins.CITED_FDES + (ins.HELPER_FDE,)
                    + ins.CITED_ONLY_FDES):
            self.assertIn(rng, fdes)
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
        saved = ins.NOP_COUNTS["pv_triple"]
        try:
            ins.NOP_COUNTS["pv_triple"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.NOP_COUNTS["pv_triple"] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved

    def test_exhibit_tiling_identity(self):
        start, end = (ins.EXHIBITS["pv_loop_calc"][0],
                      ins.EXHIBITS["pv_loop_calc"][1])
        claimed = ins._hex_bytes((PACKET / "pv_loop_calc.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 6)
        for mutate in (
                lambda ls: ls.__delitem__(0),
                lambda ls: ls.__setitem__(3, ls[2]),
                lambda ls: ls.__setitem__(
                    3, ls[3].replace("63a6", "63b6", 1)),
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
        start, end = (ins.EXHIBITS["pv_loop_wait"][0],
                      ins.EXHIBITS["pv_loop_wait"][1])
        lines = ins.objdump_lines(start, end)
        claimed = ins._hex_bytes((PACKET / "pv_loop_wait.hex").read_bytes())
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets), (1, 1, []))
        bad = [line.replace("63bf680", "63bf681", 1)
               if "63a610a" in line else line for line in lines]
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
            self.assertEqual(
                records["census"]["e8_to_wait_helper_in_this_fde"], 18)
            hex_path = packet / "pv_loop_calc.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            obj = packet / "pv_ptr_wait.objdump.txt"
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
