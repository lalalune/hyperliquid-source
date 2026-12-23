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

import node115_lu_bintableinit_caller_walk_60rsp_2sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-60rsp")
GOOD = ' 6361320:\tf3 0f 1e fa          \tendbr64'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_60rsp_2sites.objdump.txt") \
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
        ins.check("identity count detail", True, 737)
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
            with self.assertRaises((TypeError, ValueError)):
                call()

    def test_parse_line_identity(self):
        self.assertEqual(ins.parse_line(GOOD),
                         ("6361320", "f3 0f 1e fa", "endbr64", ""))
        self.assertEqual(ins.parse_line(
            " 6361c74:\te8 f7 f0 08 00\tcall   63f0d70 <__stack_chk_fail@plt>"),
            ("6361c74", "e8 f7 f0 08 00", "call",
             "63f0d70 <__stack_chk_fail@plt>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "0000000006361320 <sym+0x1>:",
                       " 6361344:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 636B320:\tf3 0f 1e fa\tendbr64",
                " 06361320:\tf3 0f 1e fa\tendbr64",
                " 6361320:\tzz zz\tendbr64",
                " 6361320:\t4\tendbr64",
                " 6361320:\tf3 0f 1e fa\tENDBR64",
                "garbage line",
                GOOD + "\r",
                " 6361320:\tf3\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 737)
        self.assertEqual(strict[0], ("6361320", "f3 0f 1e fa", "endbr64", ""))
        self.assertEqual(strict[-1][0], "63620d5")
        self.assertEqual(strict[-1][2], "jmp")
        addrs = [int(a, 16) for a, b, mn, op in strict]
        self.assertEqual(addrs, sorted(set(addrs)))
        # tiling is exact across the continuation byte lines
        self.assertEqual(addrs[0], ins.WINDOW[0])
        self.assertEqual(
            int(strict[-1][0], 16) + len(strict[-1][1].split(" ")),
            ins.WINDOW[1])
        self.assertEqual(ins._strict_tuples(
            ["Disassembly of section .text:", GOOD,
             " 6361324:\t41 57\tpush   %r15"]),
            [ins.parse_line(GOOD),
             ("6361324", "41 57", "push", "%r15")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 6361325:\t90\tnop"],
                [" 6361344:\t00 00 "],
                [GOOD, " 6361325:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x6361320), 0x6360320)
        for bad in (True, "0x6361320", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 737)
        self.assertEqual(ins.addr_of(GOOD), 0x6361320)
        self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
        self.assertEqual(ins.operands_of(GOOD), "")
        call = [l for l in strict if "\tcall" in l and "6361a28:" in l][0]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "6361a28")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "6361321"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "6361a28", 2)],
            ["6361a2d", "6361a30"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "6361350", 2)],
            ["6361344", "6361347", "6361350"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "6361321", 2),
                     lambda: ins.lines_after(tuples, "6361a28", -1),
                     lambda: ins.lines_after(tuples, "6361a28", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x6361320), 0x6361320)
        self.assertEqual(ins.num("0x6361320"), 0x6361320)
        self.assertEqual(ins.num(" 0x6361320 "), 0x6361320)
        self.assertEqual(ins.num("6361320"), 0x6361320)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x6361320..0x63620da"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x6361320, 0x63620DA), (0x200000, 0x300000),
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
        self.assertEqual(len(raw), 6672)
        self.assertEqual(rec["window"]["range"], "0x6361320..0x63620da")
        self.assertEqual(rec["window"]["bytes"], 3514)
        self.assertEqual(rec["window"]["strict_lines"], 737)
        self.assertEqual(rec["window"]["calls_total"], 42)
        self.assertEqual(rec["window"]["ret"], 0)
        self.assertEqual(rec["window"]["bsr"], 0)
        self.assertEqual(rec["window"]["lock_sub"], 0)
        self.assertEqual(rec["packet"], ins.SLUG)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x6361320..0x63620da")
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_60rsp_2sites.hex",
            "bintableinit_caller_walk_60rsp_2sites.objdump.txt"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_60rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 3514)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":737.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":737}'), {"a": 737})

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
        self.assertEqual(len(calls), 42)
        self.assertEqual(dict(Counter(t for _a, t in calls)), {
            "63f17b0": 7, "63f0b70": 7, "63bf680": 7, "63d9700": 4,
            "63c0340": 3, "6360610": 3, "63bd6c0": 2, "63ac480": 2,
            "63be4d0": 2, "63c3330": 2, "63d9880": 2, "63f0d70": 1})
        self.assertEqual([a for a, t in calls if t == "63d9880"],
                         ins.BTI_SITES)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 120)
        self.assertEqual(dict(Counter(mn for _a, mn, _t in jumps)),
                         {"jne": 46, "jmp": 41, "je": 29,
                          "jb": 2, "jbe": 2})
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"
             and not (ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1])],
            [("6361784", "63bffe0")])
        self.assertTrue(all(ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1]
                            for _a, mn, t in jumps if mn != "jmp"))
        self.assertEqual([a for a, b, mn, op in strict if mn == "push"],
                         ["6361324", "6361329", "636132b",
                          "6361334", "6361336", "6361337"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "pop"],
                         ["636177a", "636177b", "636177c",
                          "636177e", "6361780", "6361782"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"], [])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"], [])
        self.assertEqual([(a, op) for a, b, mn, op in strict
                          if mn == "lock"], [])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op],
                         ["6361347", "6361758"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x1e8(%rsp)" in op],
                         ["6361350", "6361750"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        self.assertEqual(by_addr["6361320"], ("endbr64", ""))
        self.assertEqual(by_addr["6361338"], ("sub", "$0x1f8,%rsp"))
        self.assertEqual(by_addr["636176c"], ("add", "$0x1f8,%rsp"))
        # Site 1: lea 0x60(%rsp) into r14, mov r14->rdi, call.
        self.assertEqual(by_addr["63619ec"], ("lea", "0x60(%rsp),%r14"))
        self.assertEqual(by_addr["6361a25"], ("mov", "%r14,%rdi"))
        self.assertTrue(by_addr["6361a28"][1].startswith("63d9880"))
        self.assertEqual(by_addr["63613be"][0], "je")
        self.assertTrue(by_addr["63613be"][1].startswith("63619e7"))
        # Site 2: same stack temp, low-bit je into the block.
        self.assertEqual(by_addr["6361bfa"], ("mov", "%r14,%rdi"))
        self.assertTrue(by_addr["6361c06"][1].startswith("63d9880"))
        self.assertEqual(by_addr["6361a67"][0], "je")
        self.assertTrue(by_addr["6361a67"][1].startswith("6361bef"))
        # Miss sites: lea 0x6511a00 above each, jmp rejoin after.
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lea" and "6511a00" in op],
                         ["6361dd7", "6361ed5", "6362014", "63620c7"])
        for site, rejoin in ins.MISS_REJOINS.items():
            after = ins.lines_after(strict, site, 4)
            self.assertTrue(any(
                mn == "jmp" and op.split(" ", 1)[0] == rejoin
                for _a, _b, mn, op in after), site)
        # Canary + exit.
        self.assertEqual(by_addr["6361350"], ("mov", "%rax,0x1e8(%rsp)"))
        self.assertEqual(by_addr["6361750"], ("mov", "0x1e8(%rsp),%rax"))
        self.assertEqual(by_addr["6361758"], ("sub", "%fs:0x28,%rax"))
        self.assertTrue(by_addr["6361761"][1].startswith("6361c74"))
        self.assertTrue(by_addr["6361c74"][1].startswith("63f0d70"))
        self.assertTrue(by_addr["6361784"][1].startswith("63bffe0"))
        # Phase-1 walk, drain sweep, gates, node table.
        self.assertEqual(by_addr["63613b4"], ("lea", "0x1b0(%rbx),%r12"))
        self.assertEqual(by_addr["63613f8"], ("shr", "$0x1a,%r11"))
        self.assertTrue(by_addr["636143f"][1].startswith("63bd6c0"))
        self.assertIn("6711b40", by_addr["63614a9"][1])
        self.assertIn("6511780", by_addr["6361493"][1])
        self.assertEqual(by_addr["63614d0"], ("mov", "(%rcx),%edx"))
        self.assertEqual(by_addr["6361789"], ("mov", "0x30(%r14),%r11"))
        self.assertEqual([a for a, b, mn, op in strict
                          if "6713606" in op], ["6361425", "6361a56"])
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lea" and "6727a00" in op],
                         ["6361917", "6361bef"])

    def test_metaclass_eq_identity(self):
        # Regression: exact-type checks must use identity, not
        # equality membership.  A metaclass __eq__ returning True
        # makes type(evil) in (bytes, bytearray) true, so a
        # membership-based _data would leak this foreign iterable
        # into bytes(value); identity checks reject it everywhere.
        class EqMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class Evil(metaclass=EqMeta):
            def __iter__(self):
                return iter(b"abc")

            def __len__(self):
                return 0

            def __bool__(self):
                return False

        evil = Evil()
        self.assertTrue(type(evil) in (bytes, bytearray))  # the trap
        self.assertEqual(ins._data(b"abc"), b"abc")
        self.assertEqual(ins._data(bytearray(b"abc")), b"abc")
        for call in (lambda: ins._data(evil),
                     lambda: ins.uleb(evil, 0),
                     lambda: ins.parse_sections(evil),
                     lambda: ins.parse_eh_frame(evil, 0x4000),
                     lambda: ins.check("x", True, evil),
                     lambda: ins._strict_tuples(evil),
                     lambda: ins.line_at(evil, "6361320")):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(ins.main(evil), 2)

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.WINDOW, (0x6361320, 0x63620DA))
        self.assertEqual(ins.BTI_SITES, ["6361a28", "6361c06"])
        self.assertEqual(ins.MISS_SITES,
                         ["6361de8", "6361edc", "636201d", "63620d0"])


if __name__ == "__main__":
    unittest.main()
