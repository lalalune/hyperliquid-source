#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_merge_callers.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-merge-callers"
COUNTS = {"mc_callA": 19, "mc_entryB": 14, "mc_lockB": 19,
          "mc_mergeB": 13, "mc_exitB": 21}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_merge_callers",
        ROOT / "tools" / "node115_lu_merge_callers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63b9180:\tf3 0f 1e fa          \tendbr64"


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
    for start, end in (ins.CALLER_A, ins.CALLER_B, ins.MERGE_FDE):
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["callerA"]["fde"],
                         ["0x63b9180", "0x63b91d2"])
        self.assertEqual(rec["callerB"]["fde_bytes"], 300)
        self.assertEqual(rec["exhibits_total_bytes"], 382)
        self.assertEqual(rec["exhibits_total_strict"], 86)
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
        self.assertEqual(ins.check_manifest(), 16)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.EXHIBIT_NAMES))
        self.assertEqual(records["merge_fde"],
                         ["0x63d8b20", "0x63d8e67"])

    def test_packet_exhibits_recompute(self):
        total_b = total_lines = 0
        for name in ins.EXHIBIT_NAMES:
            start, end, strict, sha = ins.EXHIBITS[name]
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
            parsed = ins.parse_objdump(PACKET / (name + ".objdump.txt"))
            self.assertEqual(len(parsed), COUNTS[name], name)
            self.assertEqual(parsed[0][0], start, name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (382, 86))
        # callerB whole is the concatenation of its four exhibits.
        b_lines = ins.objdump_lines(*ins.CALLER_B)
        self.assertEqual(
            len(ins._instruction_addrs(b_lines)), 14 + 19 + 13 + 21)
        self.assertNotIn("ret", [ins.mnemonic(l) for l in b_lines])

    def test_pinned_and_call_tables_recompute(self):
        claimed = {name: ins._hex_bytes(
            (PACKET / (name + ".hex")).read_bytes(), name)
            for name in ins.EXHIBIT_NAMES}
        for addr, hexs in ins.BYTE_CHECKS:
            want = bytes.fromhex(hexs)
            inside = [n for n in ins.EXHIBIT_NAMES
                      if ins.EXHIBITS[n][0] <= addr
                      and addr + len(want) <= ins.EXHIBITS[n][1]]
            self.assertTrue(inside, hex(addr))
            name = inside[0]
            self.assertEqual(
                claimed[name][addr - ins.EXHIBITS[name][0]:
                              addr - ins.EXHIBITS[name][0] + len(want)],
                want, hex(addr))
        for name, table in ins.DIRECT_CALLS.items():
            start = ins.EXHIBITS[name][0]
            for site, target in table:
                shown = claimed[name][site - start:site - start + 5]
                self.assertEqual(shown[0], 0xE8, hex(site))
                self.assertEqual(
                    site + 5 + struct.unpack("<i", shown[1:5])[0],
                    target, hex(site))
                self.assertEqual(
                    ins.rel32(site, _image_with(site, shown), "call"),
                    target, hex(site))
        # Census displacement table shape.
        self.assertEqual(ins.E8_CENSUS,
                         {0x63A734E: 0x63B9180, 0x63C0AD3: 0x63B91E0})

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
                lambda r: r["callerA"].__setitem__(
                    "fde", ["0x63b9181", "0x63b91d2"]),
                lambda r: r["callerB"].__setitem__("fde_bytes", 300.0),
                lambda r: r["callerA"].__setitem__("fde_bytes", True),
                lambda r: r["census"].__setitem__(
                    "e8_to_callerA", ["0x63a734f"]),
                lambda r: r["census"].__setitem__(
                    "rela_dyn_addend_hits", None),
                lambda r: r["exhibits"]["mc_callA"].__setitem__(
                    "strict", 20),
                lambda r: r["callerB"]["bookkeeping"].__setitem__(
                    "lock_counters",
                    ["+0xe8 (first lock)", "+0x78 (second lock)"]),
                lambda r: r.__setitem__("binary_bytes", True),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("callerB")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"callerA": [{1: "x", "fde": "0x63b9180"}]},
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
                    ins.claimed_ranges(bad)
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")

    def test_claimed_ranges_identity(self):
        record = {"cited_only_not_claimed": {
            "packet_250_caller_b": {"fde": ["0x63b91e0", "0x63b930c"]}},
            "exhibits": [{"range": "0x63b9400..0x63b9420"}]}
        self.assertEqual(ins.claimed_ranges(record),
                         {(0x63B9400, 0x63B9420)})
        record["exhibits"].append({"fde": ["0x63b91e0", "0x63b930c"]})
        self.assertIn((0x63B91E0, 0x63B930C),
                      ins.claimed_ranges(record))
        bounds = "0x5c00000..0x6400000 (RocksDB .text)"
        record = {"displacement_census": {"range": bounds},
                  "function": {"range": ["0x63b9190", "0x63b91e2"]},
                  "context": {"fde": "0x63b91f0..0x63b931c"}}
        self.assertEqual(ins.claimed_ranges(record),
                         {(0x63B9190, 0x63B91E2),
                          (0x63B91F0, 0x63B931C)})
        # An int must not alias a hex address through str().
        self.assertEqual(
            ins.claimed_ranges({"fde": [0x63B91E0, 0x63B930C]}), set())
        self.assertEqual(
            ins.claimed_ranges({"fde": ["63b91e0", "63b930c"]}), set())
        with self.assertRaises(ValueError):
            ins.claimed_ranges({"fde": ["0x63b930c", "0x63b91e0"]})
        with self.assertRaises(ValueError):
            ins.claimed_ranges("0x63b91e0..0x63b930c")
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins.claimed_ranges(cyclic)

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("mc_callA.hex", "../mc_callA.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 16)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "mc_callA.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "mc_callA.hex")
        self.assertEqual(len(claimed), 82)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    (text[:8] + " " + text[8:]).encode(),
                    (text[:64] + "\n" + text[64:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-2].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "mc_callA.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "mc_callA.hex")

    def test_insn_line_identity(self):
        self.assertEqual(ins.mnemonic(GOOD), "endbr64")
        self.assertEqual(ins.addr_of(GOOD), 0x63B9180)
        self.assertIsNone(ins.mnemonic(""))
        self.assertIsNone(ins.jump_target(GOOD))
        jump = (" 63b9213:\t0f 85 c7 00 00 00    "
                "\tjne    63b92e0 <x>")
        self.assertEqual(ins.jump_target(jump), 0x63B92E0)
        self.assertEqual(ins.mnemonic(jump), "jne")
        for bad in ("63b9180: f3 0f 1e fa endbr64",
                    " 063b9180:\tf3 0f 1e fa\tendbr64",
                    " 63B9180:\tf3 0f 1e fa\tendbr64",
                    " 63b9180:\tf3 0f 1e fa\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.mnemonic(bad)

    def test_objdump_range_identity(self):
        for lo, hi in ((True, 0x63B91D2), (0x63B9180, float(0x63B91D2)),
                       ("0x63b9180", 0x63B91D2)):
            with self.assertRaises(TypeError):
                ins.objdump_lines(lo, hi)
        for lo, hi in ((0x63B91D2, 0x63B9180), (0x63B9180, 0x63B9180),
                       (0x63B9180, 0x63B91D3), (0x1000, 0x2000),
                       (0x63B9180, 0x63B930C)):
            with self.assertRaises(ValueError):
                ins.objdump_lines(lo, hi)
        self.assertEqual(len(ins.objdump_lines(0x63B9180, 0x63B91D2)),
                         len((PACKET / "mc_callA.objdump.txt")
                             .read_text().splitlines()))

    def test_entry_point_identity(self):
        self.assertEqual(ins.off(0x63B9180), 0x63B9180 - 0x1000)
        for bad in (True, float(0x63B9180), "0x63b9180"):
            with self.assertRaises(TypeError):
                ins.off(bad)
        with self.assertRaises(ValueError):
            ins.off(0xFFF)
        # check() exact shape, as merged.
        ins.FAILURES.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            ins.check("fact", True)
            ins.check("fact", True, 123)
            self.assertEqual(ins.FAILURES, [])
            ins.check("fact", False, "detail")
            self.assertEqual(ins.FAILURES, ["fact"])
            for cond in (1, 0, "false", "", None, [1]):
                with self.assertRaisesRegex(TypeError, "exact bool"):
                    ins.check("fact", cond)
            for bad_name in (123, b"fact", None):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check(bad_name, True)
        ins.FAILURES.clear()
        # rel32 over a synthetic image.
        site = 0x63B9190
        image = bytearray(site)
        image[site - 0x1000:site - 0x1000 + 5] = bytes.fromhex(
            "e8 8b f9 01 00")
        self.assertEqual(ins.rel32(site, bytes(image), "call"),
                         0x63D8B20)
        self.assertIsNone(ins.rel32(site, bytes(image), "jmp"))
        image[site - 0x1000] = 0x90
        self.assertIsNone(ins.rel32(site, bytes(image), "call"))
        for bad in (True, float(site), "x"):
            with self.assertRaises(TypeError):
                ins.rel32(bad, bytes(image), "call")
        for bad_kind in ("CALL", "", None, 1):
            with self.assertRaises(ValueError):
                ins.rel32(site, bytes(image), bad_kind)
        with self.assertRaises(ValueError):
            ins.rel32(site, b"\xe8\x00", "call")
        with self.assertRaises(ValueError):
            ins.rel32(site, "not bytes", "call")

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
        for rng in (ins.CALLER_A, ins.CALLER_B, ins.MERGE_FDE):
            self.assertIn(rng, fdes)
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
        saved = ins.NOP_COUNTS["mc_exitB"]
        try:
            ins.NOP_COUNTS["mc_exitB"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.NOP_COUNTS["mc_exitB"] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved

    def test_exhibit_tiling_identity(self):
        start, end = ins.EXHIBITS["mc_callA"][0], ins.EXHIBITS["mc_callA"][1]
        claimed = ins._hex_bytes((PACKET / "mc_callA.hex").read_bytes())
        lines = ins.objdump_lines(start, end)
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 19)
        insn = [i for i, line in enumerate(lines)
                if ins.parse_line(line) is not None]
        for mutate in (
                lambda ls: ls.__delitem__(insn[5]),
                lambda ls: ls.__setitem__(insn[5], ls[insn[4]]),
                lambda ls: ls.__setitem__(
                    insn[5], ls[insn[5]].replace("63b9", "63ba", 1)),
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
        start, end = ins.CALLER_B
        lines = ins.objdump_lines(start, end)
        claimed = b"".join(
            ins._hex_bytes((PACKET / (name + ".hex")).read_bytes())
            for name in ins.EXHIBIT_NAMES[1:])
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets), (6, 7, []))
        bad = [line.replace("63d8b20", "63d8b21", 1)
               if "63b9272" in line else line for line in lines]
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
        self.assertTrue(ins.FAILURES)
        ins.FAILURES.clear()

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            records, _exhibits = ins._check_packet(packet)
            self.assertEqual(records["exhibits_total_bytes"], 382)
            hex_path = packet / "mc_callA.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            obj = packet / "mc_lockB.objdump.txt"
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


def _image_with(site, shown):
    image = bytearray(site)
    image[site - 0x1000:site - 0x1000 + len(shown)] = shown
    return bytes(image)


if __name__ == "__main__":
    unittest.main()
