import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_strinsert_18rsp_2sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-strinsert-18rsp")
GOOD = ' 63d4497:\t41 57                \tpush   %r15'


def packet_lines():
    return (PACKET / "bintableinit_caller_strinsert_18rsp_2sites.objdump.txt") \
        .read_text(encoding="utf-8").splitlines()


def synthetic_elf(eh=b"", extra_sections=()):
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 64
    shstr_off = eh_off + len(eh)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    data = bytearray(shoff + 64 * (3 + len(extra_sections)))
    data[:4] = b"\x7fELF"
    data[4:7] = bytes((2, 1, 1))
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, 64, 3 + len(extra_sections), 2)
    data[eh_off:eh_off + len(eh)] = eh
    data[shstr_off:shstr_off + len(shstr)] = shstr
    headers = [
        (0, 0, 0, 0, 0, 0),
        (1, 1, 2, 0x4000, eh_off, len(eh)),
        (11, 3, 0, 0, shstr_off, len(shstr)),
    ] + list(extra_sections)
    for i, (nm, typ, flags, addr, off, size) in enumerate(headers):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64,
                         nm, typ, flags, addr, off, size, 0, 0, 1, 0)
    return bytes(data)


def cie_fde(init=0x5000, rng=0x40):
    cie_body = b"\x01zR\x00\x01\x78\x10\x01\x1b"
    cie_body += b"\x00" * (-(8 + len(cie_body)) % 4)
    cie = struct.pack("<II", 4 + len(cie_body), 0) + cie_body
    fde_field_va = 0x4000 + len(cie) + 8
    fde_body = struct.pack("<iI", init - fde_field_va, rng)
    fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) + fde_body
    return cie + fde


def synthetic_dyn():
    data = bytearray(0x400)
    data[:4] = b"\x7fELF"
    data[4:7] = bytes((2, 1, 1))
    struct.pack_into("<Q", data, 0x20, 64)
    struct.pack_into("<HH", data, 0x36, 56, 2)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0x400000, 0x400000,
                     len(data), len(data), 0x1000)
    struct.pack_into("<IIQQQQQQ", data, 64 + 56, 2, 6, 0x200, 0x400200,
                     0x400200, 16 * 6, 16 * 6, 8)
    tags = [(7, 0x400300), (8, 48), (23, 0x400340), (2, 24), (1, 0), (0, 0)]
    for i, (tag, val) in enumerate(tags):
        struct.pack_into("<qQ", data, 0x200 + i * 16, tag, val)
    struct.pack_into("<QQq", data, 0x300, 0x401000, 8, 0)
    struct.pack_into("<QQq", data, 0x318, 0x401008, 1, 0)
    return bytes(data)


class IdentityTest(unittest.TestCase):
    def test_check_identity(self):
        before = ins.PASS
        ins.check("identity positive control", True)
        self.assertEqual(ins.PASS, before + 1)
        ins.check("identity count detail", True, 106)
        for call in (
                lambda: ins.check(123, True),
                lambda: ins.check("x", "yes"),
                lambda: ins.check("x", 1),
                lambda: ins.check("x", []),
                lambda: ins.check("x", False, {"a": 1}),
                lambda: ins.check("x", False, 1.5),
                lambda: ins.check("x", False, True),
                lambda: ins.check("", True),
                lambda: ins.check(" x ", True)):
            with self.assertRaises(ValueError):
                call()

    def test_parse_line_identity(self):
        self.assertEqual(ins.parse_line(GOOD),
                         ("63d4497", "41 57", "push", "%r15"))
        self.assertEqual(ins.parse_line(
            " 63d459e:\tf0 4d 01 71 38\tlock add %r14,0x38(%r9)"),
            ("63d459e", "f0 4d 01 71 38", "lock", "add %r14,0x38(%r9)"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "00000000063d4497 <sym+0x1>:",
                       " 63d44bb:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 63D4497:\t41 56\tpush   %r14",
                " 063d4497:\t41 56\tpush   %r14",
                " 63d4497:\tzz zz\tpush   %r15",
                " 63d4497:\t4\tpush   %r15",
                " 63d4497:\t41 57\tPUSH   %r15",
                "garbage line",
                GOOD + "\r",
                " 63d4497:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 106)
        self.assertEqual(strict[0], ("63d4497", "41 57", "push", "%r15"))
        self.assertEqual(strict[-1], ("63d463d", "c3", "ret", ""))
        addrs = [int(a, 16) for a, b, mn, op in strict]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual(ins._strict_tuples(
            ["Disassembly of section .text:", GOOD,
             " 63d4499:\t41 56\tpush   %r14"]),
            [ins.parse_line(GOOD),
             ("63d4499", "41 56", "push", "%r14")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 63d449a:\t90\tnop"],
                [" 63d44bb:\t00 00 "],
                [GOOD, " 63d449a:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x63D4497), 0x63D3497)
        for bad in (True, "0x63d4497", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_disassembly_body_identity(self):
        self.assertEqual(ins.disassembly_body([GOOD]), [GOOD])
        self.assertNotEqual(
            ins.disassembly_body([GOOD]),
            ins.disassembly_body([GOOD.replace("41 57", "41 56")]))
        # a line merely containing the substring is not a header
        with self.assertRaises(ValueError):
            ins.disassembly_body(["garbage file format here"])
        body = ins.disassembly_body(packet_lines())
        self.assertEqual(len(body), 116)
        self.assertEqual(body[2], "Disassembly of section .text:")
        self.assertEqual(
            ins.disassembly_body(
                ["x:     file format elf64-x86-64", GOOD]), [GOOD])
        for bad in ("abc", [123], None, ["garbage"], [GOOD + "\n"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.disassembly_body(bad)

    def test_parse_num_range_collect_identity(self):
        self.assertEqual(ins.parse_num(0x63D4497), 0x63D4497)
        self.assertEqual(ins.parse_num("0x63d4497"), 0x63D4497)
        self.assertEqual(ins.parse_num(" 0X63D4497 ".replace("0X", "0x")),
                         0x63D4497)
        self.assertEqual(ins.parse_num("63d4497"), 0x63D4497)
        for bad in (True, 1.5, -1, "+0x10", "0x1_0", "", None, [], "0x",
                    "12 34"):
            self.assertIsNone(ins.parse_num(bad), bad)
        self.assertEqual(
            ins.parse_range_val("0x63d4497..0x63d463e"),
            (ins.W_START, ins.W_END))
        self.assertEqual(
            ins.parse_range_val(" 0x63D4497 .. 0x63D463e (423 bytes)"),
            (ins.W_START, ins.W_END))
        self.assertEqual(ins.parse_range_val([0x200000, "0x300000"]),
                         (0x200000, 0x300000))
        for bad in ("0x300000..0x200000", "0x200000..0x300000..0x400000",
                    "0x200000..0x300000 (999 bytes)", [True, 0x300000],
                    "garbage", 123, None):
            self.assertIsNone(ins.parse_range_val(bad), bad)
        out, skipped = [], []
        ins.collect(
            {"exhibits": [{"range": "0x63d4497..0x63d463e"},
                          {"fde_range": "0x200000..0x300000"},
                          {"start_va": "0x400000",
                           "end_va_exclusive": 0x500000}],
             "windows": {"w": {"start": "0x600000", "end": 0x700000}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]}},
            out, skipped, (ins.W_START, ins.W_END))
        self.assertEqual(out, [(0x200000, 0x300000), (0x400000, 0x500000),
                               (0x600000, 0x700000)])
        self.assertEqual(skipped, [])
        out, skipped = [], []
        ins.collect(
            {"exhibits": [{"range": "0x300000..0x200000"}, "nope",
                          {"range": "garbage"}],
             "windows": [{"start": True, "end": 0x300000}],
             "exhibits2": []},
            out, skipped, (ins.W_START, ins.W_END))
        self.assertEqual(out, [])
        self.assertEqual(len(skipped), 4)
        cycle = {}
        cycle["self"] = cycle
        with self.assertRaises(ValueError):
            ins.collect(cycle, [], [], (ins.W_START, ins.W_END))
        with self.assertRaises(ValueError):
            ins.collect({}, (), [], (ins.W_START, ins.W_END))
        with self.assertRaises(ValueError):
            ins.collect({}, [], [], (ins.W_END, ins.W_START))

    def test_leb_enc_val_identity(self):
        self.assertEqual(ins.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(ins.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(ins.enc_val(b"\x01\x00\x00\x00", 0, 0x0B), (1, 4))
        self.assertEqual(ins.enc_val(b"\xff\xff\xff\xff", 0, 0x0B), (-1, 4))
        self.assertEqual(ins.enc_val(b"\x01\x00", 0, 0x02), (1, 2))
        self.assertEqual(ins.enc_val(b"\x01\x00\x00\x00", 0, 0x03), (1, 4))
        self.assertEqual(ins.enc_val(b"\x01" + b"\x00" * 7, 0, 0x00),
                         (1, 8))
        for call in (lambda: ins.uleb(b"\x80", 0),
                     lambda: ins.uleb(b"\x80\x00", 0),
                     lambda: ins.uleb(b"\x01", -1),
                     lambda: ins.uleb(b"\x01", True),
                     lambda: ins.uleb("ab", 0),
                     lambda: ins.sleb(b"\xff", 0),
                     lambda: ins.sleb(b"\xff\x7f", 0),
                     lambda: ins.enc_val(b"\x01", 0, 0x04),
                     lambda: ins.enc_val(b"\x01" * 8, 0, 0x07),
                     lambda: ins.enc_val(b"\x01" * 8, 0, True),
                     lambda: ins.enc_val(b"\x01" * 8, -1, 0x04)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = ins.parse_sections(bytearray(data))
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            self.assertEqual(len(secs[".eh_frame"]), 3)
            for bad in ("x" * 100, b"\x7fELF", b"garbage", b"", None, 42):
                with self.assertRaises(ValueError):
                    ins.parse_sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    ins.parse_sections(bytes(changed))
        secs = ins.parse_sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        dup = synthetic_elf(cie_fde(),
                            extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            ins.parse_sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = ins.parse_sections(data)
            cies, fdes = ins.parse_eh_frame(data, secs)
            self.assertTrue(cies)
            self.assertTrue(fdes)
            self.assertTrue(all(rng > 0 for init, rng in fdes))
        eh = cie_fde()
        data = synthetic_elf(eh)
        secs = ins.parse_sections(data)
        self.assertEqual(ins.parse_eh_frame(data, secs),
                         ({0: 0x1B}, [(0x5000, 0x40)]))
        data = synthetic_elf(eh + b"\x00" * 8)
        secs = ins.parse_sections(data)
        self.assertEqual(ins.parse_eh_frame(data, secs)[1],
                         [(0x5000, 0x40)])
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        for bad in (eh + b"\x00\x00\x00\x00\x01", eh[:-4],
                    cie_fde(rng=0), bytes(orphan)):
            data = synthetic_elf(bad)
            secs = ins.parse_sections(data)
            with self.assertRaises(ValueError):
                ins.parse_eh_frame(data, secs)
        for call in (lambda: ins.parse_eh_frame("x" * 100, {}),
                     lambda: ins.parse_eh_frame(b"\x00" * 64, None),
                     lambda: ins.parse_eh_frame(b"\x00" * 64, {}),
                     lambda: ins.parse_eh_frame(
                         b"\x00" * 64, {".eh_frame": ("x", 0, 16)}),
                     lambda: ins.parse_eh_frame(
                         b"\x00" * 64, {".eh_frame": (0x4000, 60, 16)})):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 4494)
        self.assertEqual(rec["window"]["start"], "0x63d4497")
        self.assertEqual(rec["window"]["end"], "0x63d463e")
        self.assertEqual(rec["window"]["bytes"], 423)
        self.assertEqual(rec["window"]["strict"], 106)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d4497..0x63d463e")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 11)
        self.assertEqual(rec["census"]["total_fdes"], 135313)
        self.assertEqual(rec["census"]["rela_dyn_total"], 60723)
        out, skipped = [], []
        ins.collect(rec, out, skipped, (ins.W_START, ins.W_END))
        self.assertEqual((out, skipped), ([], []))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_strinsert_18rsp_2sites.hex",
            "bintableinit_caller_strinsert_18rsp_2sites.objdump.txt"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_strinsert_18rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 423)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":106.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":106}'), {"a": 106})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(ins._manifest_entries(good),
                         [("a" * 64, "records.json")])
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  ../../etc/passwd\n",
                    "a" * 64 + "  *records.json\n",
                    "a" * 64 + "  MANIFEST.sha256\n",
                    good + good,
                    "a" * 64 + " records.json\n",
                    "a" * 64 + "  records.json",
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._manifest_entries(bad)

    def test_packet_census_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        calls = [(a, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn == "call"]
        self.assertEqual(calls, [
            ("63d44c7", "63f0a80"), ("63d44d3", "63d3eee"),
            ("63d44fc", "63d3b3d"), ("63d450f", "6364880"),
            ("63d4534", "63d9880"), ("63d4542", "63d3f0e"),
            ("63d4570", "63d9880"), ("63d4581", "63d4048"),
            ("63d45f0", "63f0d40"), ("63d460b", "63d39a0"),
            ("63d4627", "63f0d70")])
        self.assertEqual(dict(Counter(t for _a, t in calls))["63d9880"], 2)
        self.assertEqual([a for a, t in calls if t == "63d9700"], [])
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(jumps, [
            ("63d44e2", "ja", "63d44f9"), ("63d44f7", "jmp", "63d4503"),
            ("63d451a", "je", "63d45a3"), ("63d452a", "jne", "63d453c"),
            ("63d4566", "jne", "63d4578"), ("63d45ab", "jne", "63d45b6"),
            ("63d45b4", "jmp", "63d45c0"), ("63d4625", "je", "63d462c")])
        self.assertTrue(all(ins.W_START <= int(t, 16) < ins.W_END
                            for _a, _mn, t in jumps))
        self.assertEqual([a for a, b, mn, op in strict if mn == "push"],
                         ["63d4497", "63d4499", "63d449b", "63d44a0",
                          "63d44a5", "63d44ac"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "pop"],
                         ["63d4633", "63d4634", "63d4635", "63d4637",
                          "63d4639", "63d463b"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"],
                         ["63d463d"])
        self.assertEqual([(a, op) for a, b, mn, op in strict if mn == "lock"],
                         [("63d459e", "add %r14,0x38(%r9)")])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"], [])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op], ["63d44b4", "63d461c"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x198(%rsp)" in op], ["63d44bd", "63d4614"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        for lea, mov, jne, test, rejoin, reg, target in (
                ("63d452c", "63d4531", "63d452a", "63d4527", "63d4539",
                 "%rsi", "63d453c"),
                ("63d4568", "63d456d", "63d4566", "63d4563", "63d4575",
                 "%rdx", "63d4578")):
            self.assertEqual(by_addr[lea], ("lea", "0x18(%rsp),%r15"))
            self.assertEqual(by_addr[mov], ("mov", "%r15,%rdi"))
            self.assertEqual(by_addr[test], ("test", "%rbp,%rbp"))
            self.assertTrue(by_addr[jne][1].startswith(target))
            self.assertEqual(by_addr[rejoin], ("mov", "%r15," + reg))
        jump_targets = [op.split(" ", 1)[0] for a, b, mn, op in strict
                        if mn.startswith("j")]
        self.assertNotIn("63d452c", jump_targets)
        self.assertNotIn("63d4568", jump_targets)
        self.assertEqual(by_addr["63d44db"], ("cmp", "$0x1000,%r14"))
        self.assertIn("67277c0", by_addr["63d44e4"][1])
        self.assertIn("6727a00", by_addr["63d454b"][1])
        self.assertIn("65096c0", by_addr["63d458a"][1])
        self.assertEqual([a for a, b, mn, op in strict
                          if "6713606" in op], [])
        self.assertEqual(by_addr["63d462c"], ("add", "$0x1a8,%rsp"))
        self.assertTrue(by_addr["63d44c7"][1].startswith("63f0a80"))
        self.assertTrue(by_addr["63d45f0"][1].startswith("63f0d40"))
        self.assertTrue(by_addr["63d460b"][1].startswith("63d39a0"))
        self.assertEqual(by_addr["63d4610"], ("mov", "0x8(%rbx),%rax"))
        self.assertTrue(by_addr["63d451a"][1].startswith("63d45a3"))

    def test_main_dyn_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.dyn_entries(synthetic_dyn()), (2, 1, 1))
        for path in ("/bin/ls", sys.executable):
            total, rel, plt = ins.dyn_entries(Path(path).read_bytes())
            self.assertGreater(total, 0)
            self.assertLessEqual(rel, total)
            self.assertGreater(plt, 0)
        bad = bytearray(synthetic_dyn())
        struct.pack_into("<Q", bad, 0x200 + 16 + 8, 47)
        with self.assertRaises(ValueError):
            ins.dyn_entries(bytes(bad))
        with self.assertRaises(ValueError):
            ins.dyn_entries(b"garbage")


if __name__ == "__main__":
    unittest.main()
