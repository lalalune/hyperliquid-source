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

import node115_lu_bintableinit_caller_walk_rsp_2sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp")
GOOD = ' 6349780:\t41 54                \tpush   %r12'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_rsp_2sites.objdump.txt") \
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
        ins.check("identity count detail", True, 230)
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
                         ("6349780", "41 54", "push", "%r12"))
        self.assertEqual(ins.parse_line(
            " 6349ba3:\te8 c8 71 0a 00\tcall   63f0d70 <__stack_chk_fail@plt>"),
            ("6349ba3", "e8 c8 71 0a 00", "call",
             "63f0d70 <__stack_chk_fail@plt>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "0000000006349780 <sym+0x1>:",
                       " 6349798:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 634B780:\t41 54\tpush   %r12",
                " 06349780:\t41 54\tpush   %r12",
                " 6349780:\tzz zz\tpush   %r12",
                " 6349780:\t4\tpush   %r12",
                " 6349780:\t41 54\tPUSH   %r12",
                "garbage line",
                GOOD + "\r",
                " 6349780:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 230)
        self.assertEqual(strict[0], ("6349780", "41 54", "push", "%r12"))
        self.assertEqual(strict[-1][0], "6349bd4")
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
             " 6349782:\t55\tpush   %rbp"]),
            [ins.parse_line(GOOD),
             ("6349782", "55", "push", "%rbp")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 6349783:\t90\tnop"],
                [" 6349798:\t00 00 "],
                [GOOD, " 6349783:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x6349780), 0x6348780)
        for bad in (True, "0x6349780", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 230)
        self.assertEqual(ins.addr_of(GOOD), 0x6349780)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r12")
        call = [l for l in strict if "\tcall" in l][0]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "63498e6")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "6349781"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "63498e6", 2)],
            ["63498eb", "63498f0"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "6349816", 2)],
            ["6349805", "634980d", "6349816"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "6349781", 2),
                     lambda: ins.lines_after(tuples, "63498e6", -1),
                     lambda: ins.lines_after(tuples, "63498e6", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x6349780), 0x6349780)
        self.assertEqual(ins.num("0x6349780"), 0x6349780)
        self.assertEqual(ins.num(" 0x6349780 "), 0x6349780)
        self.assertEqual(ins.num("6349780"), 0x6349780)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x6349780..0x6349bd9"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x6349780, 0x6349BD9), (0x200000, 0x300000),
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
        self.assertEqual(len(raw), 6652)
        self.assertEqual(rec["window"], "0x6349780..0x6349bd9")
        self.assertEqual(rec["byte_size"], 1113)
        self.assertEqual(rec["strict_count"], 230)
        self.assertEqual(rec["calls_total"], 5)
        self.assertEqual(rec["bsr_count"], 1)
        self.assertEqual(rec["ret_count"], 0)
        self.assertEqual(rec["slug"], ins.SLUG)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x6349780..0x6349bd9")
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_rsp_2sites.hex",
            "bintableinit_caller_walk_rsp_2sites.objdump.txt"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 1113)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":230.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":230}'), {"a": 230})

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
            ("63498e6", "63d9880"), ("6349a43", "63d9880"),
            ("6349b99", "63d9700"), ("6349ba3", "63f0d70"),
            ("6349bcf", "63d9700")])
        self.assertEqual(dict(Counter(t for _a, t in calls))["63d9880"], 2)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 37)
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"],
            [("634982d", "63637f0"), ("63498d8", "63bd6c0"),
             ("63498eb", "63497c2"), ("6349930", "63497f9"),
             ("6349974", "6363260"), ("63499d4", "6349859"),
             ("6349a38", "634991a"), ("6349a48", "634986e"),
             ("6349a88", "63498a4"), ("6349b02", "63498a4"),
             ("6349b7b", "63499ed"), ("6349b9e", "63497f9"),
             ("6349bd4", "63498a4")])
        self.assertEqual(
            {a: t for a, mn, t in jumps if mn == "jmp"
             and not (ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1])},
            ins.EXIT_JMPS)
        self.assertTrue(all(ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1]
                            for _a, mn, t in jumps if mn != "jmp"))
        self.assertEqual([a for a, b, mn, op in strict if mn == "push"],
                         ["6349780", "6349782", "6349786"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "pop"],
                         ["6349829", "634982a", "634982b", "63498d0",
                          "63498d1", "63498d6", "634996b", "6349971",
                          "6349972"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"], [])
        self.assertEqual([(a, op) for a, b, mn, op in strict if mn == "lock"],
                         [])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"],
                         ["63499aa"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op],
                         ["6349791", "634980d", "63498af", "634994d"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x188(%rsp)" in op],
                         ["634979a", "6349805", "63498a7", "6349945"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        for block, mov, je, target in (
                ("63498e0", "63498e3", "63497bc", "63498e0"),
                ("6349a3d", "6349a40", "6349868", "6349a3d")):
            self.assertEqual(by_addr[block], ("mov", "%rsp,%r12"))
            self.assertEqual(by_addr[mov], ("mov", "%r12,%rdi"))
            self.assertTrue(by_addr[je][1].startswith(target))
        self.assertEqual(by_addr["63497b9"], ("test", "%rdi,%rdi"))
        self.assertEqual(by_addr["6349865"], ("test", "%rbp,%rbp"))
        self.assertIn("6713606", by_addr["63497a2"][1])
        self.assertEqual(by_addr["63497a9"], ("cmpb", "$0x0,(%rax)"))
        self.assertTrue(by_addr["63497ac"][1].startswith("6349838"))
        self.assertEqual(by_addr["6349838"], ("cmp", "$0x1000,%rdx"))
        self.assertTrue(by_addr["634983f"][1].startswith("6349980"))
        self.assertIn("67277c0", by_addr["6349845"][1])
        self.assertEqual(by_addr["6349859"], ("cmp", "$0x23,%edx"))
        self.assertTrue(by_addr["634985c"][1].startswith("6349805"))
        self.assertEqual(by_addr["6349980"],
                         ("movabs", "$0x7000000000000000,%r10"))
        self.assertEqual(by_addr["63499aa"], ("bsr", "%r8,%r9"))
        self.assertEqual(by_addr["63497b2"], ("lea", "0x1b0(%rdi),%r12"))
        self.assertEqual(by_addr["634985e"], ("lea", "0x1b0(%rbp),%r12"))
        self.assertEqual([a for a, b, mn, op in strict
                          if "6511a00" in op], ["6349b80", "6349bb6"])
        self.assertEqual(by_addr["634978a"], ("sub", "$0x190,%rsp"))
        self.assertEqual([a for a, b, mn, op in strict
                          if (mn, op) == ("add", "$0x190,%rsp")],
                         ["634981c", "63498c2", "634995c"])

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.WINDOW, (0x6349780, 0x6349BD9))
        self.assertEqual(ins.BTI_SITES, ["63498e6", "6349a43"])
        self.assertEqual(ins.MISS_SITES, ["6349b99", "6349bcf"])
        self.assertEqual(ins.EXPECTED["strict"], 230)


if __name__ == "__main__":
    unittest.main()
