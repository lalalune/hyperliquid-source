#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_coop_context.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
re-spelled hex, int-aliased claimed ranges).
"""
import ast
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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-coop-context"
COUNTS = {"coop": 44, "proceed": 58}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_coop_context",
        ROOT / "tools" / "node115_lu_coop_context.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 5cf3b90:\t41 56                \tpush   r14"


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", machine=62):
    names = ["", ".text", ".eh_frame", ".rela.dyn", ".shstrtab"]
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
        (offsets[".rela.dyn"], 4, 2, 0x402800, 0x2800, 0x18, 0, 0, 8, 24),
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
    for start, end in ((ins.COOP, ins.PROCEED) + ins.CALLER_FDES):
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["census"]["coop_got_sites"]["count"], 52)
        self.assertEqual(rec["claimed"]["coop"]["range"],
                         ["0x5cf3b90", "0x5cf3c32"])
        self.assertEqual(rec["tls_offsets"]["base"], -4400)
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 12)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins._check_manifest(), 12)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.EXHIBIT_NAMES))
        self.assertEqual(records["claimed"]["proceed"]["bytes"], 195)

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
            self.assertEqual(calls, list(ins.CALL_SITES[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (357, 102))

    def test_call_and_jump_tables_recompute(self):
        claimed = {name: ins._hex_bytes(
            (PACKET / (name + ".hex")).read_bytes(), name)
            for name in ins.EXHIBIT_NAMES}
        # Coop tail jmp is the only direct jump to proceed; proceed
        # has the only direct (E8) exhibited call, to _Unwind_Resume.
        site, target = ins.JUMPS["coop"][-1]
        shown = claimed["coop"][site - ins.COOP[0]:
                                site - ins.COOP[0] + 5]
        self.assertEqual(shown[0], 0xE9)
        self.assertEqual(site + 5 + struct.unpack("<i", shown[1:5])[0],
                         ins.PROCEED[0])
        self.assertEqual(target, ins.PROCEED[0])
        direct = []
        for name, table in ins.CALL_SITES.items():
            start = ins.EXHIBITS[name][0]
            for site in table:
                if claimed[name][site - start] == 0xE8:
                    rel = struct.unpack(
                        "<i", claimed[name][site - start + 1:
                                            site - start + 5])[0]
                    direct.append((site, site + 5 + rel))
        self.assertEqual(direct, [(0x5CFC3CE, 0x63F0A50)])
        self.assertEqual(ins.GOT_EXPECTED[0x64E0520], ins.COOP[0])
        self.assertEqual(len(ins.GOT_SITES), 52)
        self.assertIn(0x5CF2EFE, ins.GOT_SITES)

    def test_census_and_tls_recompute(self):
        rec = packet_records()
        self.assertEqual(rec["census"]["coop_got_sites"]["sites"],
                         [hex(s) for s in ins.GOT_SITES])
        self.assertEqual(
            [c["site"] for c in rec["census"]["proceed_direct_e8_callers"]],
            [hex(s) for s in ins.PROCEED_E8_SITES])
        coop = ins._hex_bytes((PACKET / "coop.hex").read_bytes(), "coop")
        offsets = ins.validate_tls_record(coop, rec)
        self.assertEqual(offsets, {"base": -4400, "state_byte": -4328,
                                   "route_byte": -4330,
                                   "object_pointer": -4360})
        for mutate in (
                lambda r: r["tls_offsets"].__setitem__("base", -4400.0),
                lambda r: r["tls_offsets"].__setitem__("base", True),
                lambda r: r["tls_offsets"].__delitem__("base"),
                lambda r: r.__setitem__("tls_offsets", None)):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins.validate_tls_record(coop, bad)
        for bad in ("coop", [0x41], None, 123):
            with self.assertRaises(ValueError):
                ins.tls_offsets(bad)
        with self.assertRaises(ValueError):
            ins.tls_offsets(coop[:8])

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
                lambda r: r["census"]["coop_got_sites"].__setitem__(
                    "count", 51),
                lambda r: r["claimed"]["coop"].__setitem__(
                    "bytes", 162.0),
                lambda r: r["census"].__setitem__(
                    "coop_direct_e8_callers", True),
                lambda r: r["target"].__setitem__("node", None),
                lambda r: r["claimed"]["proceed"].__setitem__(
                    "full_instructions", 57),
                lambda r: r["census"]["coop_got_sites"]["sites"]
                .__setitem__(0, "0x14e1ffc"),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("census")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"census": [{1: "x", "fde": "0x5cf3b90"}]},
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
            {"claimed": {"coop": {"range": ["0x5cf3b90", "0x5cf3c32"]},
                         "proceed": {"range": ["0x5cfc310",
                                               "0x5cfc3d3"]}},
             "census": {"proceed_direct_e8_callers":
                        [{"fde": ["0x5a34440", "0x5a3539f"]}]},
             "cited_not_claimed":
                 {"helper": {"fde": ["0x5cf2d30", "0x5cf2fef"]}}}, out)
        self.assertEqual(sorted(out), [ins.COOP, ins.PROCEED])
        # An int must not alias a hex address through int(v, 16).
        out = []
        ins._ranges_from({"fde": [0x5CF3B90, 0x5CF3C32]}, out)
        ins._ranges_from({"fde": ["5cf3b90", "5cf3c32"]}, out)
        ins._ranges_from({"range": ["0x5cf3b90", "0x5cf3c32"]},
                         out, meta=True)
        self.assertEqual(out, [])
        with self.assertRaises(ValueError):
            ins._ranges_from({"fde": ["0x5cf3c32", "0x5cf3b90"]}, [])
        with self.assertRaises(ValueError):
            ins._ranges_from("0x5cf3b90..0x5cf3c32", [])
        with self.assertRaises(TypeError):
            ins._ranges_from({}, ())
        with self.assertRaises(TypeError):
            ins._ranges_from({}, [], meta=1)
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins._ranges_from(cyclic, [])

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("coop.hex", "../coop.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 12)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "coop.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "coop.hex")
        self.assertEqual(len(claimed), 162)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    (" ".join(text[i:i + 2]
                              for i in range(0, len(text) - 1, 2))
                     + "\n").encode(),
                    (text[:40] + "\n" + text[40:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-3].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "coop.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "coop.hex")

    def test_insn_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "5cf3b90")
        self.assertEqual(parsed[2], "push")
        self.assertIsNone(ins._parse_line(""))
        for bad in ("5cf3b90: 41 56 push",
                    "05cf3b90:\t41 56\tpush",
                    "5CF3B90:\t41 56\tpush",
                    "5cf3b90:\t41 56\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_objdump_range_identity(self):
        for lo, hi in ((True, ins.COOP[1]), (ins.COOP[0], float(ins.COOP[1])),
                       ("0x5cf3b90", ins.COOP[1])):
            with self.assertRaises(TypeError):
                ins.objdump_lines(lo, hi)
        for lo, hi in ((ins.COOP[1], ins.COOP[0]), (ins.COOP[0], ins.COOP[0]),
                       (ins.COOP[0], ins.COOP[1] + 1), (0x1000, 0x2000),
                       (ins.COOP[0], ins.PROCEED[1])):
            with self.assertRaises(ValueError):
                ins.objdump_lines(lo, hi)
        self.assertEqual(
            len(ins.objdump_lines(*ins.COOP)),
            len((PACKET / "coop.objdump.txt").read_text().splitlines()))

    def test_entry_point_identity(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                ins.fail(message)
        with self.assertRaises(SystemExit):
            ins.fail("checked fact")
        # va_to_off: nested original and table reader agree exactly.
        source = (ROOT / "tools" / "node115_lu_coop_context.py") \
            .read_text(encoding="utf-8")
        tree = ast.parse(source)
        nested = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) \
                    and node.name == "va_to_off":
                namespace = {}
                exec(compile(ast.Module(body=[node], type_ignores=[]),
                             "node115_lu_coop_context.py", "exec"),
                     namespace)
                nested = namespace["va_to_off"]
                break
        self.assertIsNotNone(nested)
        probes = [0, 0x4303FF, 0x430400, 0x1419300, 0x5CF3B90,
                  0x63F3C20, 0x64C6648, 0x64DF458, 0x64E0520,
                  0x64EE158, 0x64EEA20, 0x7FFFFFFF]
        for va in probes:
            self.assertEqual(nested(va), ins._va_to_off(va), hex(va))
        for bad in (True, float(0x430400), "0x430400", None):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                nested(bad)
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins._va_to_off(bad)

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
        self.assertIn(".rela.dyn", sections)
        fdes = ins._parse_eh_frame(eh, 0x401800)
        for rng in ((ins.COOP, ins.PROCEED) + ins.CALLER_FDES):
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
        saved = ins.NOP_COUNTS["coop"]
        try:
            ins.NOP_COUNTS["coop"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.NOP_COUNTS["coop"] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved
        saved = ins.GOT_SITES
        try:
            ins.GOT_SITES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_SITES = saved

    def test_exhibit_tiling_identity(self):
        start, end = ins.COOP
        claimed = ins._hex_bytes((PACKET / "coop.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 44)
        first = next(i for i, line in enumerate(lines) if " 5cf3b90:" in line)
        for mutate in (
                lambda ls: ls.__delitem__(first),
                lambda ls: ls.__setitem__(first + 1, ls[first]),
                lambda ls: ls.__setitem__(
                    first + 1, ls[first + 1].replace("5cf3", "5cf4", 1)),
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
        start, end = ins.PROCEED
        lines = ins.objdump_lines(start, end)
        claimed = ins._hex_bytes((PACKET / "proceed.hex").read_bytes())
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets),
                         (6, 7, [0x5CFC3A5]))
        bad = [line.replace("63f0a50", "63f0a51", 1)
               if "5cfc3ce" in line else line for line in lines]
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
        self.assertTrue(str(ctx.exception.code).startswith("FAIL: "),
                        ctx.exception.code)
        self.assertNotIn("Verified", out.getvalue())

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            records, _exhibits = ins._check_packet(packet)
            self.assertEqual(
                records["census"]["coop_got_sites"]["count"], 52)
            hex_path = packet / "coop.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            # Re-wrapped at twenty bytes per line is also refused:
            # the recorded spelling is one line.
            text = raw.decode().strip()
            hex_path.write_text(
                "\n".join(text[i:i + 40]
                          for i in range(0, len(text), 40)) + "\n")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            obj = packet / "proceed.objdump.txt"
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
        self.assertEqual(ins._validate_records(rec)["target"]["bytes"],
                         105896032)


if __name__ == "__main__":
    unittest.main()
