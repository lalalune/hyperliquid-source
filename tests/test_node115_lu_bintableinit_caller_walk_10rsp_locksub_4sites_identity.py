import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-4sites-walk-10rsp-locksub")
GOOD = ' 63ec900:\t41 57                \tpush   %r15'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_10rsp_locksub_4sites.objdump.txt") \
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
        ins.check("identity count detail", True, 407)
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
                         ("63ec900", "41 57", "push", "%r15"))
        self.assertEqual(ins.parse_line(
            " 63ed03e:\te8 2d 3d 00 00\tcall   63f0d70 <__stack_chk_fail@plt>"),
            ("63ed03e", "e8 2d 3d 00 00", "call",
             "63f0d70 <__stack_chk_fail@plt>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "00000000063ec900 <sym+0x1>:",
                       " 63ec920:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 63EC900:\t41 57\tpush   %r15",
                " 063ec900:\t41 57\tpush   %r15",
                " 63ec900:\tzz zz\tpush   %r15",
                " 63ec900:\t4\tpush   %r15",
                " 63ec900:\t41 57\tPUSH   %r15",
                "garbage line",
                GOOD + "\r",
                " 63ec900:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 407)
        self.assertEqual(strict[0], ("63ec900", "41 57", "push", "%r15"))
        self.assertEqual(strict[-1][0], "63ed068")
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
             " 63ec902:\t41 56\tpush   %r14"]),
            [ins.parse_line(GOOD),
             ("63ec902", "41 56", "push", "%r14")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 63ec903:\t90\tnop"],
                [" 63ec920:\t00 00 "],
                [GOOD, " 63ec903:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x63EC900), 0x63EB900)
        for bad in (True, "0x63ec900", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 407)
        self.assertEqual(ins.addr_of(GOOD), 0x63EC900)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r15")
        call = [l for l in strict if "\tcall" in l and "63ecb28:" in l][0]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "63ecb28")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "63ec901"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "63ecb28", 2)],
            ["63ecb2d", "63ecb30"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "63ec920", 2)],
            ["63ec914", "63ec917", "63ec920"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "63ec901", 2),
                     lambda: ins.lines_after(tuples, "63ecb28", -1),
                     lambda: ins.lines_after(tuples, "63ecb28", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x63EC900), 0x63EC900)
        self.assertEqual(ins.num("0x63ec900"), 0x63EC900)
        self.assertEqual(ins.num(" 0x63ec900 "), 0x63EC900)
        self.assertEqual(ins.num("63ec900"), 0x63EC900)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x63ec900..0x63ed06d"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x63EC900, 0x63ED06D), (0x200000, 0x300000),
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
        self.assertEqual(skipped, [4])  # "nope" is a name, not a range
        # Counts, names, addresses and range strings as committed priors write them.
        out, skipped = [], [0]
        ins.collect({"exhibits": 242,
                     "windows": ["mg_entry", "0x1543ce0", 306,
                                 "0x5eecbb0..0x5eecd7e", "0x20..0x10", None]},
                    out, skipped)
        self.assertEqual((out, skipped), ([(0x5eecbb0, 0x5eecd7e)], [2]))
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
        self.assertEqual(len(raw), 4168)
        self.assertEqual(rec["window"], "0x63ec900..0x63ed06d")
        self.assertEqual(rec["byte_size"], 1901)
        self.assertEqual(rec["strict_count"], 407)
        self.assertEqual(rec["calls_total"], 17)
        self.assertEqual(rec["bsr_count"], 0)
        self.assertEqual(rec["ret_count"], 0)
        self.assertEqual(rec["slug"], ins.SLUG)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63ec900..0x63ed06d")
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_10rsp_locksub_4sites.hex",
            "bintableinit_caller_walk_10rsp_locksub_4sites.objdump.txt",
            "../../../tools/node115_lu_bintableinit_caller_"
            "walk_10rsp_locksub_4sites.py",
            "../../../tests/test_node115_lu_bintableinit_caller_"
            "walk_10rsp_locksub_4sites.py"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        hexb = (PACKET / "bintableinit_caller_walk_10rsp_locksub_"
                "4sites.hex").read_bytes()
        self.assertEqual(len(hexb), 1901)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":407.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":407}'), {"a": 407})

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
        self.assertEqual(len(calls), 17)
        self.assertEqual(dict(Counter(t for _a, t in calls)), {
            "63d9880": 4, "63d9700": 4, "63ead50": 1, "63ec7a0": 1,
            "63637f0": 1, "6360ed0": 1, "6364400": 1, "63eb870": 1,
            "63bd6c0": 1, "6363260": 1, "63f0d70": 1})
        self.assertEqual([a for a, t in calls if t == "63d9880"],
                         ins.BTI_SITES)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 69)
        self.assertEqual(dict(Counter(mn for _a, mn, _t in jumps)),
                         {"je": 24, "jmp": 22, "jne": 19,
                          "jb": 2, "ja": 1, "jbe": 1})
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"
             and not (ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1])],
            [("63ecadb", "6360ed0")])
        self.assertTrue(all(ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1]
                            for _a, mn, t in jumps if mn != "jmp"))
        self.assertEqual(len([a for a, b, mn, op in strict
                              if mn == "push"]), 6)
        self.assertEqual(len([a for a, b, mn, op in strict
                              if mn == "pop"]), 6)
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"], [])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"], [])
        self.assertEqual([(a, op) for a, b, mn, op in strict
                          if mn == "lock"],
                         [("63eca2f", "sub %r9,0x38(%r8)")])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op],
                         ["63ec917", "63ecab1", "63ecb08"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x198(%rsp)" in op],
                         ["63ec920", "63ecaa9", "63ecb00"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        self.assertEqual(by_addr["63ec900"], ("push", "%r15"))
        self.assertEqual(by_addr["63ec90d"], ("sub", "$0x1a8,%rsp"))
        self.assertEqual(by_addr["63ecac2"], ("add", "$0x1a8,%rsp"))
        # Four site blocks: lea 0x10(%rsp), mov into rdi, call; each
        # entered by exactly one je after test %r12,%r12.
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lea" and "0x10(%rsp)" in op],
                         ["63ecb20", "63ecb80", "63ecbf8", "63ece16"])
        for site, block in ins.SITE_BLOCKS.items():
            self.assertTrue(by_addr[site][1].startswith("63d9880"), site)
            je = ins.SITE_JE[site]
            self.assertEqual(by_addr[je][0], "je")
            self.assertTrue(by_addr[je][1].startswith(block), site)
            self.assertEqual(
                [a for a, b, mn, op in strict
                 if mn == "je" and op.split(" ", 1)[0] == block], [je])
            kind, addr = ins.SITE_REJOIN[site]
            after = ins.lines_after(strict, site, 2)
            if kind == "jmp":
                self.assertTrue(any(
                    mn == "jmp" and op.split(" ", 1)[0] == addr
                    for _a, _b, mn, op in after), site)
            else:
                self.assertEqual(after[0][0], addr)
        # Miss sites: lea 0x6511a00 above each, jmp rejoin after.
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lea" and "6511a00" in op],
                         ["63ecea0", "63ecf30", "63ecfd3", "63ed04d"])
        for site, rejoin in ins.MISS_REJOINS.items():
            after = ins.lines_after(strict, site, 2)
            self.assertTrue(any(
                mn == "jmp" and op.split(" ", 1)[0] == rejoin
                for _a, _b, mn, op in after), site)
        # Canary + exit + lock sub.
        self.assertEqual(by_addr["63ec920"], ("mov", "%rax,0x198(%rsp)"))
        for ca in ins.CANARY:
            self.assertEqual(by_addr[ca], ("sub", "%fs:0x28,%rax"))
        self.assertTrue(by_addr["63ecaba"][1].startswith("63ed03e"))
        self.assertTrue(by_addr["63ecb11"][1].startswith("63ed03e"))
        self.assertTrue(by_addr["63ed03e"][1].startswith("63f0d70"))
        self.assertTrue(by_addr["63ecadb"][1].startswith("6360ed0"))
        self.assertEqual(by_addr["63eca2f"],
                         ("lock", "sub %r9,0x38(%r8)"))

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
                     lambda: ins.line_at(evil, "63ec900")):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(ins.main(evil), 2)


    def test_malformed_prior_record_fails_skipped_check(self):
        # Regression: an unreadable/malformed prior records.json must
        # fail the collector check, not be silently excluded while
        # disjointness passes on the remaining priors.
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "good-records.json")
            bad_json = os.path.join(tmp, "bad-records.json")
            bad_range = os.path.join(tmp, "bad-range-records.json")
            missing = os.path.join(tmp, "missing-records.json")
            with open(good, "w", encoding="utf-8") as fh:
                json.dump({"exhibits": [{"range": "0x1000..0x2000"}]}, fh, sort_keys=True)
            with open(bad_json, "w", encoding="utf-8") as fh:
                fh.write('{"exhibits":}')
            with open(bad_range, "w", encoding="utf-8") as fh:
                json.dump({"exhibits": [{"range": "garbage"}]}, fh, sort_keys=True)
            priors, skipped = ins.scan_priors(
                [good, bad_json, bad_range, missing])
            self.assertEqual(priors, [(0x1000, 0x2000)])
            self.assertEqual(skipped, [3])
            before = len(ins.fails)
            ins.check_priors_skipped(skipped)
            self.assertEqual(len(ins.fails), before + 1)
            self.assertEqual(ins.fails[-1], "collector skipped 0")
            del ins.fails[before:]
            priors, skipped = ins.scan_priors([good])
            self.assertEqual((priors, skipped), ([(0x1000, 0x2000)], [0]))
            before = len(ins.passes)
            ins.check_priors_skipped(skipped)
            self.assertEqual(len(ins.passes), before + 1)
            self.assertEqual(ins.passes[-1], "collector skipped 0")
            del ins.passes[before:]
        for call in (lambda: ins.scan_priors("records.json"),
                     lambda: ins.check_priors_skipped([True]),
                     lambda: ins.check_priors_skipped([]),
                     lambda: ins.check_priors_skipped([-1])):
            with self.assertRaises(ValueError):
                call()

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.WINDOW, (0x63EC900, 0x63ED06D))
        self.assertEqual(ins.BTI_SITES,
                         ["63ecb28", "63ecb8d", "63ecc05", "63ece23"])
        self.assertEqual(ins.MISS_SITES,
                         ["63eceb9", "63ecf4e", "63ecfe9", "63ed063"])


if __name__ == "__main__":
    unittest.main()
