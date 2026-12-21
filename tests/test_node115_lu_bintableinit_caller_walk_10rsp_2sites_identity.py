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

import node115_lu_bintableinit_caller_walk_10rsp_2sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-10rsp")
GOOD = ' 636b940:\t41 57                \tpush   %r15'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_10rsp_2sites.objdump.txt") \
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


class IdentityTest(unittest.TestCase):
    def test_check_identity(self):
        before = len(ins.passes)
        ins.check("identity positive control", True)
        self.assertEqual(len(ins.passes), before + 1)
        ins.check("identity count detail", True, 228)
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
                         ("636b940", "41 57", "push", "%r15"))
        self.assertEqual(ins.parse_line(
            " 636ba57:\tf0 4d 01 75 38\tlock add %r14,0x38(%r13)"),
            ("636ba57", "f0 4d 01 75 38", "lock", "add %r14,0x38(%r13)"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "000000000636b940 <sym+0x1>:",
                       " 636b965:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 636B940:\t41 57\tpush   %r15",
                " 0636b940:\t41 57\tpush   %r15",
                " 636b940:\tzz zz\tpush   %r15",
                " 636b940:\t4\tpush   %r15",
                " 636b940:\t41 57\tPUSH   %r15",
                "garbage line",
                GOOD + "\r",
                " 636b940:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 228)
        self.assertEqual(strict[0], ("636b940", "41 57", "push", "%r15"))
        self.assertEqual(strict[-1][0], "636bd8b")
        self.assertEqual(strict[-1][2], "call")
        addrs = [int(a, 16) for a, b, mn, op in strict]
        self.assertEqual(addrs, sorted(set(addrs)))
        # tiling is exact across the continuation byte lines
        self.assertEqual(addrs[0], ins.WINDOW[0])
        self.assertEqual(
            int(strict[-1][0], 16) + len(strict[-1][1].split(" ")),
            ins.WINDOW[1])
        self.assertEqual(ins._strict_tuples(
            ["Disassembly of section .text:", GOOD,
             " 636b942:\t41 56\tpush   %r14"]),
            [ins.parse_line(GOOD),
             ("636b942", "41 56", "push", "%r14")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 636b943:\t90\tnop"],
                [" 636b965:\t00 00 "],
                [GOOD, " 636b943:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x636B940), 0x636A940)
        for bad in (True, "0x636b940", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 228)
        self.assertEqual(ins.addr_of(GOOD), 0x636B940)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r15")
        call = [l for l in strict if "\tcall" in l][1]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "636baf8")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "636b941"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "636baf8", 2)],
            ["636bafd", "636bb00"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "636ba87", 2)],
            ["636ba83", "636ba85", "636ba87"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "636b941", 2),
                     lambda: ins.lines_after(tuples, "636baf8", -1),
                     lambda: ins.lines_after(tuples, "636baf8", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x636B940), 0x636B940)
        self.assertEqual(ins.num("0x636b940"), 0x636B940)
        self.assertEqual(ins.num(" 0x636B940 "), 0x636B940)
        self.assertEqual(ins.num("636b940"), 0x636B940)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x636b940..0x636bd90"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x636B940, 0x636BD90), (0x200000, 0x300000),
                               (0x400000, 0x500000), (0x600000, 0x700000)])
        self.assertEqual(skipped, [0])
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x300000..0x200000"}, "nope",
                          {"range": "garbage"},
                          {"range": "0x200000..0x300000 (999 bytes)"}],
             "windows": [{"start": True, "end": 0x300000}]},
            out, skipped)
        self.assertEqual(out, [])
        self.assertEqual(skipped, [5])
        out, skipped = [], [0]
        ins.collect({"exhibits": "nope"}, out, skipped)
        self.assertEqual((out, skipped), ([], [1]))
        cycle = {}
        cycle["self"] = cycle
        with self.assertRaises(ValueError):
            ins.collect(cycle, [], [0])
        with self.assertRaises(ValueError):
            ins.collect({}, (), [0])
        with self.assertRaises(ValueError):
            ins.collect({}, [], [])

    def test_leb_enc_value_identity(self):
        self.assertEqual(ins.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(ins.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(ins.enc_value(b"\x01\x00\x00\x00", 0, 0x0B), (1, 4))
        self.assertEqual(ins.enc_value(b"\xff\xff\xff\xff", 0, 0x0B), (-1, 4))
        self.assertEqual(ins.enc_value(b"\x01\x00", 0, 0x02), (1, 2))
        self.assertEqual(ins.enc_value(b"\x01\x00\x00\x00", 0, 0x03), (1, 4))
        self.assertEqual(ins.enc_value(b"\x01" + b"\x00" * 7, 0, 0x00),
                         (1, 8))
        for call in (lambda: ins.uleb(b"\x80", 0),
                     lambda: ins.uleb(b"\x80\x00", 0),
                     lambda: ins.uleb(b"\x01", -1),
                     lambda: ins.uleb(b"\x01", True),
                     lambda: ins.uleb("ab", 0),
                     lambda: ins.sleb(b"\xff", 0),
                     lambda: ins.sleb(b"\xff\x7f", 0),
                     lambda: ins.enc_value(b"\x01", 0, 0x04),
                     lambda: ins.enc_value(b"\x01" * 8, 0, 0x0D),
                     lambda: ins.enc_value(b"\x01" * 8, 0, True),
                     lambda: ins.enc_value(b"\x01" * 8, -1, 0x04)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = ins.parse_sections(bytearray(data))
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            self.assertEqual(len(secs[".eh_frame"]), 4)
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
            eh_addr, eh_off, eh_size, _entsize = secs[".eh_frame"]
            fdes = ins.parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
            self.assertTrue(fdes)
            self.assertTrue(all(hi > lo for lo, hi in fdes))
        eh = cie_fde()
        self.assertEqual(ins.parse_eh_frame(eh, 0x4000), [(0x5000, 0x5040)])
        self.assertEqual(ins.parse_eh_frame(eh + b"\x00" * 8, 0x4000),
                         [(0x5000, 0x5040)])
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        for bad in (eh + b"\x00\x00\x00\x00\x01", eh[:-4],
                    cie_fde(rng=0), bytes(orphan), b"garbage!"):
            with self.assertRaises(ValueError):
                ins.parse_eh_frame(bad, 0x4000)
        for call in (lambda: ins.parse_eh_frame("x" * 100, 0x4000),
                     lambda: ins.parse_eh_frame(eh, None),
                     lambda: ins.parse_eh_frame(eh, True),
                     lambda: ins.parse_eh_frame(eh, 0)):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 5894)
        self.assertEqual(rec["window"]["start"], "0x636b940")
        self.assertEqual(rec["window"]["end"], "0x636bd90")
        self.assertEqual(rec["window"]["bytes"], 1104)
        self.assertEqual(rec["window"]["strict_lines"], 228)
        self.assertEqual(rec["window"]["calls_total"], 6)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x636b940..0x636bd90")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 6)
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_10rsp_2sites.hex",
            "bintableinit_caller_walk_10rsp_2sites.objdump.txt"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_10rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 1104)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":228.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":228}'), {"a": 228})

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
            ("636b99c", "6364880"), ("636baf8", "63d9880"),
            ("636bb5d", "63d9880"), ("636bcee", "63d9700"),
            ("636bd81", "63d9700"), ("636bd8b", "63f0d70")])
        self.assertEqual(dict(Counter(t for _a, t in calls))["63d9880"], 2)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 36)
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"],
            [("636bae2", "636b996"), ("636bb00", "636b9bd"),
             ("636bb46", "636b9f5"), ("636bb67", "636ba17"),
             ("636bbad", "636ba38"), ("636bbbd", "636b996"),
             ("636bc0d", "636bb80"), ("636bc5a", "636bb1c"),
             ("636bccd", "636bbd5"), ("636bcf3", "636ba38"),
             ("636bd60", "636bc24"), ("636bd86", "636b9f5")])
        self.assertTrue(all(ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1]
                            for _a, _mn, t in jumps))
        self.assertEqual([a for a, b, mn, op in strict if mn == "push"],
                         ["636b940", "636b945", "636b947", "636b949",
                          "636b94b", "636b94f"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "pop"],
                         ["636ba7d", "636ba7e", "636ba7f", "636ba81",
                          "636ba83", "636ba85"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"],
                         ["636ba87"])
        self.assertEqual([(a, op) for a, b, mn, op in strict if mn == "lock"],
                         [("636ba57", "add %r14,0x38(%r13)")])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"],
                         ["636bab9"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op], ["636b95e", "636ba64"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x198(%rsp)" in op], ["636b967", "636ba5c"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        for lea, mov, je, reg, target in (
                ("636baf0", "636baf5", "636b9b7", "%r12", "636baf0"),
                ("636bb50", "636bb55", "636ba11", "%rdx", "636bb50")):
            self.assertEqual(by_addr[lea], ("lea", "0x10(%rsp)," + reg))
            self.assertEqual(by_addr[mov], ("mov", reg + ",%rdi"))
            self.assertTrue(by_addr[je][1].startswith(target))
        self.assertEqual(by_addr["636b975"], ("cmp", "$0x1000,%rdx"))
        self.assertTrue(by_addr["636b97c"][1].startswith("636ba90"))
        self.assertIn("67277c0", by_addr["636b982"][1])
        self.assertIn("6727a00", by_addr["636b9f8"][1])
        self.assertIn("65096c0", by_addr["636b957"][1])
        self.assertEqual([a for a, b, mn, op in strict
                          if "6511a00" in op], ["636bcd8", "636bd6b"])
        self.assertEqual(by_addr["636ba73"], ("add", "$0x1a8,%rsp"))
        self.assertEqual(by_addr["636b950"], ("sub", "$0x1a8,%rsp"))
        self.assertTrue(by_addr["636b99c"][1].startswith("6364880"))
        self.assertEqual(by_addr["636b9a1"], ("mov", "%rax,%rbx"))
        self.assertEqual(by_addr["636bd21"], ("cmp", "%r15,0x140(%rsi)"))
        self.assertEqual(by_addr["636bc65"], ("cmp", "%r15,0x120(%rdx)"))

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.WINDOW, (0x636B940, 0x636BD90))
        self.assertEqual(ins.BTI_SITES, ["636baf8", "636bb5d"])
        self.assertEqual(ins.MISS_SITES, ["636bcee", "636bd81"])


if __name__ == "__main__":
    unittest.main()
