import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]

# Load the verifier by exact path: importing this test must not
# mutate sys.path or os.environ.
import importlib.util as _importlib_util
_spec = _importlib_util.spec_from_file_location(
    "node115_lu_bintableinit_caller",
    ROOT / "tools" / "node115_lu_bintableinit_caller.py")
ins = _importlib_util.module_from_spec(_spec)
_spec.loader.exec_module(ins)


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller")
GOOD = ' 63cba12:\t41 56                \tpush   %r14'


def packet_lines():
    return (PACKET / "bintableinit_caller.objdump.txt") \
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
        ins.check("identity count detail", True, 1015)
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
                         ("63cba12", "41 56", "push", "%r14"))
        self.assertEqual(ins.parse_line(
            " 63cc9e9:\te8 82 43 02 00\tcall   63f0d70 <__stack_chk_fail@plt>"),
            ("63cc9e9", "e8 82 43 02 00", "call",
             "63f0d70 <__stack_chk_fail@plt>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "00000000063cba10 <sym+0x1>:",
                       " 63cba40:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 636BD90:\t41 57\tpush   %r15",
                " 063cba12:\t41 57\tpush   %r15",
                " 63cba12:\tzz zz\tpush   %r15",
                " 63cba12:\t4\tpush   %r15",
                " 63cba12:\t41 57\tPUSH   %r15",
                "garbage line",
                GOOD + "\r",
                " 63cba12:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 1015)
        self.assertEqual(strict[0], ("63cba10", "41 57",
                                      "push", "%r15"))
        self.assertEqual(strict[-1][0], "63ccd1d")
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
             " 63cba14:\t41 55\tpush   %r13"]),
            [ins.parse_line(GOOD),
             ("63cba14", "41 55", "push", "%r13")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 63cba15:\t90\tnop"],
                [" 63cba40:\t00 00 "],
                [GOOD, " 63cba15:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x63CBA10), 0x63CAA10)
        for bad in (True, "0x63cba10", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 1015)
        self.assertEqual(ins.addr_of(GOOD), 0x63CBA12)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r14")
        call = [l for l in strict if "\tcall" in l and "63cbf88:" in l][0]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "63cbf88")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "63cba11"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "63cbf88", 2)],
            ["63cbf8d", "63cbf90"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "63cbf88", 2)],
            ["63cbf80", "63cbf85", "63cbf88"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "63cba11", 2),
                     lambda: ins.lines_after(tuples, "63cbf88", -1),
                     lambda: ins.lines_after(tuples, "63cbf88", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x63CBA10), 0x63CBA10)
        self.assertEqual(ins.num("0x63cba10"), 0x63CBA10)
        self.assertEqual(ins.num(" 0x63cba10 "), 0x63CBA10)
        self.assertEqual(ins.num("63cba10"), 0x63CBA10)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x63cba10..0x63ccd22"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x63CBA10, 0x63CCD22), (0x200000, 0x300000),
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
        self.assertEqual(len(raw), 8138)
        self.assertEqual(rec["fde"]["start"], "0x63cba10")
        self.assertEqual(rec["fde"]["end"], "0x63ccd22")
        self.assertEqual(rec["fde"]["bytes"], 4882)
        self.assertEqual(rec["fde"]["strict"], 1015)
        self.assertEqual(rec["fde"]["rets"], ["0x63cbd80"])
        self.assertEqual(rec["packet_number"], 275)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63cba10..0x63ccd22")
        self.assertEqual(
            len(rec["call_census"]["bin_table_init"]["sites"]), 10)
        self.assertEqual(
            len(rec["call_census"]["lu_miss_handler"]["sites"]), 10)
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller.hex",
            "bintableinit_caller.objdump.txt",
            "../../../tools/node115_lu_bintableinit_caller.py",
            "../../../tests/test_node115_lu_bintableinit_caller.py"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        hexb = (PACKET / "bintableinit_caller.hex").read_bytes()
        self.assertEqual(len(hexb), 4882)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":1015.0}', b'{"a":false}', b'{"a":null}',
                    b'[1,2]', b'{"a":}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":1015}'), {"a": 1015})
        # no null/bool fact is recorded in this packet, so those
        # spellings must not alias a count (false is not ret 1)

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
        self.assertEqual(len(calls), 49)
        self.assertEqual(dict(Counter(t for _a, t in calls)), {
            "63d9880": 10, "63d9700": 10, "63f0b70": 4,
            "63f17b0": 3, "63bf680": 3, "63c3730": 3,
            "63c3990": 3, "63d3aa0": 2, "63637f0": 2,
            "63bd6c0": 2, "6363260": 2, "6364880": 1,
            "63f0a60": 1, "63d39a0": 1, "634ebb0": 1,
            "63f0d70": 1})
        self.assertEqual([a for a, t in calls if t == "63d9880"],
                         ins.BTI_SITES)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 166)
        self.assertEqual(dict(Counter(mn for _a, mn, _t in jumps)),
                         {"jmp": 62, "jne": 51, "je": 50, "jbe": 2,
                          "ja": 1})
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"
             and not (ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1])],
            [])
        self.assertEqual(len([a for a, b, mn, op in strict
                              if mn == "push"]), 6)
        self.assertEqual(len([a for a, b, mn, op in strict
                              if mn == "pop"]), 6)
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"],
                         ["63cbd80"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"],
                         ["63cc46e"])
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lock"], ins.LOCK_SITES)
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op],
                         ["63cba39", "63cbd5d"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x1e8(%rsp)" in op],
                         ["63cba42", "63cbd55"])
        self.assertEqual([(a, op) for a, b, mn, op in strict
                          if "0x60(%rsp)" in op],
                         [(s, "0x60(%%rsp),%s" % r)
                          for s, r in ins.LEA60_SITES])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        self.assertEqual(by_addr["63cba10"], ("push", "%r15"))
        self.assertEqual(by_addr["63cba23"], ("sub", "$0x1f8,%rsp"))
        # Ten site blocks: lea 0x60(%rsp),%R then mov %R,%rdi within
        # five instructions above each call, jmp rejoin within four
        # below it.
        for site in ins.BTI_SITES:
            window = strict[max(0, ins.idx_at(strict, site) - 5):
                            ins.idx_at(strict, site)]
            good = False
            for j, (_a, _b, mn, op) in enumerate(window):
                if mn == "lea" and op.startswith("0x60(%rsp),"):
                    reg = op.split(",", 1)[1]
                    if any(mn2 == "mov" and op2 == "%s,%%rdi" % reg
                           for _x, _y, mn2, op2 in window[j:]):
                        good = True
            self.assertTrue(good, site)
            self.assertTrue(by_addr[site][1].startswith("63d9880"), site)
            after = ins.lines_after(strict, site, 4)
            self.assertTrue(any(
                mn == "jmp"
                and op.split(" ", 1)[0] == ins.BTI_REJOINS[site]
                for _a, _b, mn, op in after), site)
        # Miss sites: lea 0x6511a00 above each, exact arg pattern.
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "lea" and "6511a00" in op],
                         ins.MISS_LEA_SITES)
        for site in ins.MISS_SITES:
            window = strict[max(0, ins.idx_at(strict, site) - 8):
                            ins.idx_at(strict, site)]
            ops = [(mn, op) for _a, _b, mn, op in window]
            self.assertTrue(any(mn == "lea" and "# 6511a00" in op
                                for mn, op in ops), site)
            self.assertIn(("xor", "%r9d,%r9d"), ops)
            self.assertIn(("mov", "$0x1,%r8d"), ops)
            self.assertIn(("mov", "%rbx,%rdi"), ops)
        # Canary check, fail call, trylock/unlock, lock sites.
        self.assertEqual(by_addr["63cba42"],
                         ("mov", "%rax,0x1e8(%rsp)"))
        self.assertEqual(by_addr["63cbd55"],
                         ("mov", "0x1e8(%rsp),%rax"))
        self.assertEqual(by_addr["63cbd5d"], ("sub", "%fs:0x28,%rax"))
        self.assertEqual(by_addr["63cbd66"][0], "jne")
        self.assertTrue(by_addr["63cbd66"][1].startswith("63cc9e9"))
        self.assertTrue(by_addr["63cc9e9"][1].startswith("63f0d70"))
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "call"
                          and op.split(" ", 1)[0] == "63f17b0"],
                         ins.TRYLOCK_SITES)
        self.assertEqual([a for a, b, mn, op in strict
                          if mn == "call"
                          and op.split(" ", 1)[0] == "63f0b70"],
                         ins.UNLOCK_SITES)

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
                     lambda: ins.line_at(evil, "63cbf88")):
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

    def test_mixed_key_mapping_identity(self):
        # Regression: mapping keys are validated as exact text
        # before any sorted() over them, so a mixed-key mapping
        # raises ValueError, never a bare TypeError from comparing
        # int with str.
        for bad in ({1: "a", "b": 2}, {"a": 1, 2: "b"},
                    {None: 1, "a": 2}, {(1, 2): 3, "a": 4}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._exact_keys(bad, ["a", "b"], "table")
                with self.assertRaises(ValueError):
                    ins.collect(bad, [], [0])
                with self.assertRaises(ValueError):
                    ins._json_value(bad, "records", False,
                                    frozenset(), 0)
        for nested in ({"exhibits": [{1: "x", "range": "0x1..0x2"}]},
                       {"outer": {"a": 1, 2: "b"}},
                       {"exhibits": [{"range": {1: 2, "a": 3}}]}):
            with self.subTest(nested=nested):
                with self.assertRaises(ValueError):
                    ins.collect(nested, [], [0])
                with self.assertRaises(ValueError):
                    ins._json_value(nested, "records", False,
                                    frozenset(), 0)
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")
        with self.assertRaises(ValueError):
            ins._exact_keys({"a": 1}, ["a", "b"], "table")
        with self.assertRaises(ValueError):
            ins._exact_keys([("a", 1)], ["a"], "table")

    def test_read_file_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = os.path.join(tmp, "exhibit.hex")
            with open(real, "wb") as fh:
                fh.write(b"exact bytes")
            self.assertEqual(ins._read_file(real, "exhibit"),
                             b"exact bytes")
            link = os.path.join(tmp, "link.hex")
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                ins._read_file(link, "exhibit")
            dangling = os.path.join(tmp, "dangling.hex")
            os.symlink(os.path.join(tmp, "missing"), dangling)
            with self.assertRaises(ValueError):
                ins._read_file(dangling, "exhibit")
            sub = os.path.join(tmp, "packet")
            os.mkdir(sub)
            with open(os.path.join(sub, "records.json"), "wb") as fh:
                fh.write(b"{}")
            dir_link = os.path.join(tmp, "packet-link")
            os.symlink(sub, dir_link)
            with self.assertRaises(ValueError):
                ins._read_file(os.path.join(dir_link, "records.json"),
                               "records.json")
            with self.assertRaises(ValueError):
                ins._read_file(sub, "exhibit")
            with self.assertRaises(ValueError):
                ins._read_file(os.path.join(tmp, "missing"), "exhibit")

    def test_imports_do_not_mutate_environment(self):
        # Neither the verifier nor the original test may rewrite
        # os.environ/sys.path at import time; the prior-corpus root is
        # passed to the temp-copy verifier child process explicitly.
        script = (
            "import importlib.util, os, sys\n"
            "env0 = dict(os.environ)\n"
            "path0 = list(sys.path)\n"
            "for name, path in (('verifier', sys.argv[1]),"
            " ('orig_test', sys.argv[2])):\n"
            "    spec = importlib.util.spec_from_file_location(name, path)\n"
            "    module = importlib.util.module_from_spec(spec)\n"
            "    spec.loader.exec_module(module)\n"
            "assert dict(os.environ) == env0, 'os.environ mutated'\n"
            "assert list(sys.path) == path0, 'sys.path mutated'\n"
            "print('import-purity-ok')\n")
        result = subprocess.run(
            [sys.executable, "-c", script,
             str(ROOT / "tools"
                 / "node115_lu_bintableinit_caller.py"),
             str(ROOT / "tests"
                 / "test_node115_lu_bintableinit_caller.py")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("import-purity-ok", result.stdout)

    def test_run_verifier_env_is_child_only(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "orig_test_env",
            str(ROOT / "tests"
                / "test_node115_lu_bintableinit_caller.py"))
        orig = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(orig)
        captured = {}

        class Result:
            returncode = 0
            stdout = ""

        def fake_run(argv, **kwargs):
            captured.update(kwargs)
            return Result()

        env0 = dict(os.environ)
        real_run = orig.subprocess.run
        orig.subprocess.run = fake_run
        try:
            rc, _out = orig.run_verifier("/tmp", None)
        finally:
            orig.subprocess.run = real_run
        self.assertEqual(rc, 0)
        self.assertEqual(dict(os.environ), env0)
        self.assertIsNot(captured["env"], os.environ)
        self.assertEqual(captured["env"]["NODE115_PRIOR_ROOT"], orig.ROOT)
        self.assertEqual(captured["env"].get("PYTHONPATH"),
                         env0.get("PYTHONPATH"))

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual(ins.WINDOW, (0x63CBA10, 0x63CCD22))
        self.assertEqual(ins.BTI_SITES,
                         ["63cbf88", "63cc080", "63cc0e5", "63cc37d",
                          "63cc3ef", "63cc503", "63cc691", "63cc6ab",
                          "63cc705", "63ccbdc"])
        self.assertEqual(ins.MISS_SITES,
                         ["63cc79b", "63cc8ab", "63cc93b", "63cc9d5",
                          "63cca71", "63ccc10", "63ccc41", "63ccc72",
                          "63ccca3", "63ccd18"])
        self.assertEqual(ins.EXPECTED["ret"], 1)
        # original ok()/fail() entry points keep exact identity
        before = len(ins.passes)
        ins.ok(True, "ok positive control")
        self.assertEqual(len(ins.passes), before + 1)
        for cond, msg in ((1, "x"), ("false", "x"), ([1], "x"),
                          (True, 123), (False, None)):
            with self.assertRaisesRegex(
                    ValueError, "exact bool condition and str message"):
                ins.ok(cond, msg)
        before = len(ins.fails)
        ins.fail("fail positive control")
        self.assertEqual(len(ins.fails), before + 1)
        del ins.fails[before:]
        for msg in (123, None, b"x", ["x"]):
            with self.assertRaises(ValueError):
                ins.fail(msg)

if __name__ == "__main__":
    unittest.main()
