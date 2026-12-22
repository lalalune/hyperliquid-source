#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_rwlock_read_wait.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-rwlock-read-wait"
COUNTS = {"wait": 426}


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_rwlock_read_wait",
        ROOT / "tools" / "node115_lu_rwlock_read_wait.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 5bb1a60:\t55                   \tpush   rbp"


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def exhibit_lines(name):
    return (PACKET / "fde1a60.objdump.txt").read_text(
        encoding="utf-8").splitlines()


def exhibit_bytes(name):
    start, end = ins.EXHIBITS[name][0], ins.EXHIBITS[name][1]
    return ins._objdump_bytes(exhibit_lines(name), start, end)


def synthetic_elf(eh=b"", rela=b"", machine=62):
    names = ["", ".text", ".eh_frame", ".rela.dyn", ".rodata",
             ".dynsym", ".dynstr", ".shstrtab"]
    shstr = b""
    offsets = {}
    for name in names:
        offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    dynstr = b"\x00syscall\x00sched_yield\x00"
    dynsym = b"\x00" * 24
    dynsym += struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    dynsym += struct.pack("<IBBHQQ", 9, 0x12, 0, 0, 0, 0)
    data = bytearray(0x3000)
    data[0x1800:0x1800 + len(eh)] = eh
    data[0x1900:0x1900 + len(rela)] = rela
    data[0x1A00:0x1A00 + len(dynsym)] = dynsym
    data[0x1C80:0x1C80 + len(dynstr)] = dynstr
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
        (offsets[".rodata"], 1, 2, 0x1B00, 0x1B00, 0x100, 0, 0, 8, 0),
        (offsets[".dynsym"], 11, 2, 0x401A00, 0x1A00, len(dynsym),
         0, 0, 8, 24),
        (offsets[".dynstr"], 3, 2, 0x401C80, 0x1C80, len(dynstr),
         0, 0, 1, 0),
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
    for name in ("wait",):
        start, end = ins.FDES[name]
        field = len(out) + 8
        loc = start - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc, end - start)
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        rec = ins._validate_records(packet_records())
        self.assertEqual(rec["bodies"]["wait"]["bytes"], 1706)
        self.assertEqual(rec["bodies"]["wait"]["instructions"], 426)
        self.assertEqual(
            rec["bodies"]["wait"]["instructions_excluding_nop_padding"],
            417)
        self.assertEqual(rec["caller_sites"],
                         {"e8_total": 0, "got_total": 127,
                          "self_got_slot": "0x64e0fd8"})
        self.assertEqual(rec["census"]["internal_calls"]
                         ["cleanup_got_64ec150"], 5)
        self.assertEqual(rec["panic_paths"]["overflow"]["message"],
                         "RwLock reader count overflow")
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 8)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins.check_manifest(), 8)
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(sorted(exhibits), sorted(ins.EXHIBIT_NAMES))
        self.assertEqual(records["bodies"]["wait"]["ret"], "0x5bb20a2")

    def test_packet_exhibits_recompute(self):
        total_b = total_lines = 0
        for name in ins.EXHIBIT_NAMES:
            start, end, strict, sha = ins.EXHIBITS[name]
            lines = exhibit_lines(name)
            self.assertEqual(
                ins.strict_count(PACKET / "fde1a60.objdump.txt"),
                COUNTS[name], name)
            claimed = exhibit_bytes(name)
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
            self.assertEqual(calls, list(ins.CALL_SITES[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            self.assertEqual(rets, list(ins.RET_SITES[name]), name)
            parsed = ins.parse_objdump(PACKET / "fde1a60.objdump.txt")
            self.assertEqual(len(parsed), COUNTS[name], name)
            self.assertEqual(parsed[0][0], start, name)
            total_b += end - start
            total_lines += COUNTS[name]
        self.assertEqual((total_b, total_lines), (1706, 426))
        wait_hex = ins._hex_bytes((PACKET / "fde1a60.hex").read_bytes(),
                                  "fde1a60.hex")
        self.assertEqual(wait_hex, exhibit_bytes("wait"))
        self.assertEqual(hashlib.sha256(wait_hex).hexdigest(),
                         ins.W_SHA)

    def test_pinned_and_call_tables_recompute(self):
        claimed = {name: exhibit_bytes(name)
                   for name in ins.EXHIBIT_NAMES}
        for addr, hexs in ins.BYTE_CHECKS:
            want = bytes.fromhex(hexs)
            inside = [n for n in ins.EXHIBIT_NAMES
                      if ins.EXHIBITS[n][0] <= addr
                      and addr + len(want) <= ins.EXHIBITS[n][1]]
            self.assertEqual(len(inside), 1, hex(addr))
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
        for name, table in ins.GOT_CALLS.items():
            start = ins.EXHIBITS[name][0]
            for site, slot in table:
                shown = claimed[name][site - start:site - start + 6]
                self.assertEqual(shown[:2], b"\xff\x15", hex(site))
                self.assertEqual(
                    site + 6 + struct.unpack("<i", shown[2:6])[0],
                    slot, hex(site))
        self.assertEqual(ins.CENSUS_GOT, 127)
        self.assertEqual(ins.SELF_SLOT, 0x64E0FD8)
        self.assertEqual(ins.GOT_ADDENDS[0x64E0FD8], 0x5BB1A60)
        self.assertEqual(len(ins.NOP_SITES), 9)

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
                lambda r: r["bodies"]["wait"].__setitem__("bytes", 1705),
                lambda r: r["bodies"]["wait"].__setitem__(
                    "bytes", 1706.0),
                lambda r: r["bodies"]["wait"].__setitem__(
                    "instructions", True),
                lambda r: r["caller_sites"].__setitem__("got_total", 126),
                lambda r: r["caller_sites"].__setitem__("e8_total", None),
                lambda r: r["bodies"]["wait"].__setitem__(
                    "range", "0x5bb1a61..0x5bb210a"),
                lambda r: r["census"]["internal_calls"].__setitem__(
                    "cleanup_got_64ec150", 4),
                lambda r: r["panic_paths"]["overflow"].__setitem__(
                    "message_len", 27),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("census")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"bodies": [{1: "x", "wait": "0x5bb1a60"}]},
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
                    good.replace("fde1a60.hex", "../fde1a60.hex", 1),
                    good.replace(lines[0][:8], "zzzzzzzz", 1),
                    good.replace("  ", " ", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)
        self.assertEqual(len(ins._manifest_entries(good)), 8)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "fde1a60.hex").read_bytes()
        claimed = ins._hex_bytes(raw, "fde1a60.hex")
        self.assertEqual(len(claimed), 1706)
        text = raw.decode()
        for bad in (text.upper().encode(),
                    (text[:8] + " " + text[8:]).encode(),
                    (text[:64] + "\n" + text[64:]).encode(),
                    text.rstrip("\n").encode(),
                    (text + "\n").encode(),
                    text[:-2].encode()):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(bad, "fde1a60.hex")
        for bad in (123, None, ["ab"]):
            with self.assertRaises(ValueError):
                ins._hex_bytes(bad, "fde1a60.hex")

    def test_insn_line_identity(self):
        self.assertEqual(ins.parse_line(GOOD)[2], "push")
        self.assertEqual(int(ins.parse_line(GOOD)[0], 16), 0x5BB1A60)
        self.assertIsNone(ins.parse_line(""))
        jump = (" 5bb1ac6:\t74 68                "
                "\tje     5bb1b30 <x>")
        self.assertEqual(ins.parse_line(jump)[3].split(" ")[0],
                         "5bb1b30")
        self.assertEqual(ins.parse_line(jump)[2], "je")
        for bad in ("5bb1a60: 55 push rbp",
                    " 05bb1a60:\t55\tpush   rbp",
                    " 5BB1A60:\t55\tpush   rbp",
                    " 5bb1a60:\t55\t",
                    "garbage", GOOD + "\n", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_line(bad)

    def test_objdump_bytes_identity(self):
        start, end = ins.EXHIBITS["wait"][0], ins.EXHIBITS["wait"][1]
        lines = exhibit_lines("wait")
        self.assertEqual(len(ins._objdump_bytes(lines, start, end)), 1706)
        insn = [i for i, line in enumerate(lines)
                if ins.parse_line(line) is not None]
        for mutate in (
                lambda ls: ls.__delitem__(insn[5]),
                lambda ls: ls.__setitem__(insn[5], ls[insn[4]]),
                lambda ls: ls.append("garbage")):
            bad = list(lines)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._objdump_bytes(bad, start, end)
        with self.assertRaises(ValueError):
            ins._objdump_bytes(lines, end, start)
        with self.assertRaises(ValueError):
            ins._objdump_bytes("not lines", start, end)

    def test_entry_point_identity(self):
        # fail()/run() exact shapes, as merged.
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                ins.fail(message)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                ins.fail("checked fact")
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("FAIL: checked fact", err.getvalue())
        for bad in ("echo hi", [], ["echo", 1], [""], None, 123):
            with self.assertRaises(ValueError):
                ins.run(bad)
        self.assertEqual(ins.run([sys.executable, "-c",
                                  "print('ok')"]), "ok\n")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                ins.run(["/nonexistent-node115-binary"])
        self.assertIn("FAIL: command failed", err.getvalue())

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
        rela = struct.pack("<QQq", 0x64E0FD8, 8, 0x5BB1A60)
        data = synthetic_elf(eh=eh, rela=rela)
        sections = ins._sections(data)
        self.assertEqual(sections[".text"][:3], (0x2000, 0x1000, 0x100))
        self.assertEqual(sections[".rela.dyn"][:3],
                         (0x401900, 0x1900, 24))
        fdes = ins._parse_eh_frame(eh, 0x401800)
        for name in ("wait",):
            self.assertIn(ins.FDES[name], fdes)
        self.assertEqual(ins._reloc_addends(data),
                         {0x64E0FD8: "5bb1a60"})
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

    def test_got_imports_identity(self):
        rela = struct.pack("<QQq", 0x64E06B8, (1 << 32) | 6, 0)
        rela += struct.pack("<QQq", 0x64E1558, (2 << 32) | 6, 0)
        rela += struct.pack("<QQq", 0x64E0FD8, 8, 0x5BB1A60)
        data = synthetic_elf(rela=rela)
        self.assertEqual(ins._got_imports(data),
                         {0x64E06B8: "syscall",
                          0x64E1558: "sched_yield"})
        bad = synthetic_elf(
            rela=struct.pack("<QQq", 0x64E06B8, (99 << 32) | 6, 0))
        with self.assertRaises(ValueError):
            ins._got_imports(bad)
        dup = synthetic_elf(rela=rela + struct.pack(
            "<QQq", 0x64E06B8, (2 << 32) | 6, 0))
        with self.assertRaises(ValueError):
            ins._got_imports(dup)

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
        saved = ins.GOT_ADDENDS[0x64E0FD8]
        try:
            ins.GOT_ADDENDS[0x64E0FD8] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_ADDENDS[0x64E0FD8] = saved
        saved = ins.MANIFEST_NAMES
        try:
            ins.MANIFEST_NAMES = saved[:-1]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.MANIFEST_NAMES = saved

    def test_exhibit_tiling_identity(self):
        start, end = ins.EXHIBITS["wait"][0], ins.EXHIBITS["wait"][1]
        claimed = ins._hex_bytes((PACKET / "fde1a60.hex").read_bytes())
        lines = exhibit_lines("wait")
        rows = ins._exhibit_tuples(lines, start, end, claimed)
        self.assertEqual(len(rows), 426)
        insn = [i for i, line in enumerate(lines)
                if ins.parse_line(line) is not None]
        for mutate in (
                lambda ls: ls.__delitem__(insn[5]),
                lambda ls: ls.__setitem__(insn[5], ls[insn[4]]),
                lambda ls: ls.__setitem__(
                    insn[5], ls[insn[5]].replace("5bb1", "5bb2", 1)),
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
        start, end = ins.FDES["wait"]
        lines = exhibit_lines("wait")
        claimed = exhibit_bytes("wait")
        calls, jumps, rets = ins._parse_body(lines, claimed, start, end)
        self.assertEqual((len(calls), len(jumps), rets),
                         (20, 81, [0x5BB20A2]))
        bad = [line.replace("5bb3ca0", "5bb3ca1", 1)
               if "5bb1f09" in line else line for line in lines]
        with self.assertRaises(ValueError):
            ins._parse_body(bad, claimed, start, end)
        with self.assertRaises(ValueError):
            ins._parse_body(lines, claimed, end, start)
        with self.assertRaises(ValueError):
            ins._parse_body([], claimed, start, end)

    def test_main_fail_closed_without_binary(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        argv = sys.argv
        err = io.StringIO()
        try:
            sys.argv = ["node115_lu_rwlock_read_wait.py"]
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    ins.main()
        finally:
            sys.argv = argv
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("FAIL: identity reader", err.getvalue())

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            records, _exhibits = ins._check_packet(packet)
            self.assertEqual(records["bodies"]["wait"]["bytes"], 1706)
            hex_path = packet / "fde1a60.hex"
            raw = hex_path.read_bytes()
            hex_path.write_bytes(raw.upper())
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
            # Futex-number corruption fails at its own needle check.
            body = bytearray(bytes.fromhex(raw.decode().strip()))
            body[0x5BB1DD0 - 0x5BB1A60 + 1] = 0xCB
            hex_path.write_bytes(body.hex().encode() + b"\n")
            with self.assertRaisesRegex(ValueError, "futex nr 202"):
                ins._check_packet(packet)
            # Golden-ratio corruption fails at its own needle check.
            body = bytearray(bytes.fromhex(raw.decode().strip()))
            body[0x5BB1A98 - 0x5BB1A60 + 2] ^= 0x01
            hex_path.write_bytes(body.hex().encode() + b"\n")
            with self.assertRaisesRegex(ValueError, "golden ratio"):
                ins._check_packet(packet)
            hex_path.write_bytes(raw)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["bodies"]["wait"]["bytes"] = 1705
            rec_path.write_text(json.dumps(rec))
            with self.assertRaisesRegex(ValueError, "1706"):
                ins._check_packet(packet)
            shutil.copy(PACKET / "records.json", rec_path)
            obj = packet / "fde1a60.objdump.txt"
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
        self.assertEqual(
            ins._validate_records(rec)["bodies"]["wait"]["sha256"],
            ins.W_SHA)


if __name__ == "__main__":
    unittest.main()
