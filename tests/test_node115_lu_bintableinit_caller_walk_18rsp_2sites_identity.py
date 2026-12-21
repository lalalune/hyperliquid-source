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

import node115_lu_bintableinit_caller_walk_18rsp_2sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-18rsp")
GOOD = ' 63d4171:\t41 54                \tpush   %r12'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_18rsp_2sites.objdump.txt") \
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
    fde_field = len(cie) + 8
    fde_body = struct.pack("<iI", init - (0x4000 + fde_field), rng)
    fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) + fde_body
    return cie + fde


class IdentityTest(unittest.TestCase):
    def test_check_identity(self):
        before = ins.PASS
        ins.check("identity positive control", True)
        self.assertEqual(ins.PASS, before + 1)
        ins.check("identity count detail", True, 70)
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
        self.assertEqual(ins.parse_line(GOOD), (0x63D4171, "push", "%r12"))
        self.assertEqual(ins.parse_line(
            " 63d41a9:\te8 d2 56 00 00\tcall   63d9880 <sym>"),
            (0x63D41A9, "call", "63d9880 <sym>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "00000000063d4171 <sym+0x1>:",
                       " 63d4190:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 63D4171:\t41 54\tpush   %r12",
                " 063d4171:\t41 54\tpush   %r12",
                " 63d4171:\tzz zz\tpush   %r12",
                " 63d4171:\t4\tpush   %r12",
                " 63d4171:\t41 54\tPUSH   %r12",
                "garbage line",
                GOOD + "\r",
                " 63d4171:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 70)
        self.assertEqual(strict[0], (0x63D4171, "push", "%r12"))
        self.assertEqual(strict[-1][0], 0x63D4284)
        self.assertEqual(strict[-1][1], "jmp")
        addrs = [a for a, mn, op in strict]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual(addrs[0], ins.WIN_START)
        self.assertEqual(strict[-1][0] + 5, ins.WIN_END)
        self.assertEqual(ins._strict_tuples(
            ["Disassembly of section .text:", GOOD,
             " 63d4173:\t55\tpush   %rbp"]),
            [ins.parse_line(GOOD), (0x63D4173, "push", "%rbp")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 63d4174:\t90\tnop"],
                [" 63d4190:\t00 00 "],
                [GOOD, " 63d4174:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x63D4171), 0x63D3171)
        for bad in (True, "0x63d4171", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 70)
        self.assertEqual(ins.addr_of(GOOD), 0x63D4171)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r12")
        self.assertEqual(ins.jump_target("63d41b1 <sym>"), 0x63D41B1)
        # call_target reads the rel32 from the image itself
        image = bytearray(ins.toff(0x63D41A9) + 5)
        image[ins.toff(0x63D41A9)] = 0xE8
        struct.pack_into("<i", image, ins.toff(0x63D41A9) + 1,
                         0x63D9880 - (0x63D41A9 + 5))
        self.assertEqual(ins.call_target(0x63D41A9, bytes(image)), 0x63D9880)
        self.assertEqual(ins.call_target(0x63D41A9, bytearray(image)),
                         0x63D9880)
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.jump_target("*%rax"),
                     lambda: ins.jump_target(""),
                     lambda: ins.jump_target(None),
                     lambda: ins.call_target(0x63D41A9, b""),
                     lambda: ins.call_target(True, bytes(image)),
                     lambda: ins.call_target(0x63D41A9, "not bytes")):
            with self.assertRaises(ValueError):
                call()
        bad = bytearray(image)
        bad[ins.toff(0x63D41A9)] = 0x90
        with self.assertRaises(ValueError):
            ins.call_target(0x63D41A9, bytes(bad))

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x63D4171), 0x63D4171)
        self.assertEqual(ins.num("0x63d4171"), 0x63D4171)
        self.assertEqual(ins.num(" 0x63D4171 "), 0x63D4171)
        self.assertEqual(ins.num("63d4171"), 0x63D4171)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        self.assertEqual(ins.entry_range({"range": "0x63d4171..0x63d4289"}),
                         (ins.WIN_START, ins.WIN_END))
        self.assertEqual(
            ins.entry_range({"address": "0x63d4171", "size_bytes": 280}),
            (ins.WIN_START, ins.WIN_END))
        self.assertIsNone(ins.entry_range({"name": "x"}))
        for bad in ({"start": "0x2000", "end": "0x1000"},
                    {"start": True, "end": 0x2000},
                    {"range": "garbage"},
                    {"address": "0x1000", "size_bytes": 0},
                    "nope"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.entry_range(bad)
        out, skipped = [], []
        ins.collect(
            {"exhibits": [{"range": "0x63d4171..0x63d4289"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "window": {"start": "0x63d4171", "end": "0x63d4289"},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x63D4171, 0x63D4289), (0x200000, 0x300000),
                               (0x400000, 0x500000), (0x600000, 0x700000),
                               (0x63D4171, 0x63D4289)])
        self.assertEqual(skipped, [])
        out, skipped = [], []
        ins.collect(
            {"exhibits": [{"range": "0x300000..0x200000"}, "nope",
                          {"range": "garbage"},
                          {"range": "0x200000..0x300000 (999 bytes)"}],
             "windows": [{"start": True, "end": 0x300000}]},
            out, skipped)
        self.assertEqual(out, [])
        self.assertEqual(len(skipped), 5)
        out, skipped = [], []
        ins.collect({"exhibits": "nope"}, out, skipped)
        self.assertEqual(out, [])
        self.assertEqual(len(skipped), 1)
        cycle = {}
        cycle["self"] = cycle
        with self.assertRaises(ValueError):
            ins.collect(cycle, [], [])
        with self.assertRaises(ValueError):
            ins.collect({}, (), [])

    def test_leb_enc_val_identity(self):
        self.assertEqual(ins.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(ins.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(ins.enc_val(b"\x01\x00\x00\x00", 0, 0x0B), (1, 4))
        self.assertEqual(ins.enc_val(b"\xff\xff\xff\xff", 0, 0x0B), (-1, 4))
        self.assertEqual(ins.enc_val(b"\x01\x00", 0, 0x02), (1, 2))
        self.assertEqual(ins.enc_val(b"\x01\x00\x00\x00", 0, 0x03), (1, 4))
        self.assertEqual(ins.enc_val(b"\x01" + b"\x00" * 7, 0, 0x00), (1, 8))
        self.assertEqual(ins.enc_val(b"\xe5\x8e\x26", 0, 0x01), (624485, 3))
        for call in (lambda: ins.uleb(b"\x80", 0),
                     lambda: ins.uleb(b"\x80\x00", 0),
                     lambda: ins.uleb(b"\x01", -1),
                     lambda: ins.uleb(b"\x01", True),
                     lambda: ins.uleb("ab", 0),
                     lambda: ins.sleb(b"\xff", 0),
                     lambda: ins.sleb(b"\xff\x7f", 0),
                     lambda: ins.enc_val(b"\x01", 0, 0x04),
                     lambda: ins.enc_val(b"\x01" * 8, 0, 0x0D),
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
            _eh_addr, eh_off, eh_size, _entsize = secs[".eh_frame"]
            cies, fdes = ins.parse_eh_frame(data[eh_off:eh_off + eh_size],
                                            eh_off)
            self.assertTrue(cies)
            self.assertTrue(fdes)
            self.assertTrue(all(rng > 0 for _init, rng in fdes))
        eh = cie_fde()
        cies, fdes = ins.parse_eh_frame(eh, 0x4000)
        self.assertEqual(fdes, [(0x5000, 0x40)])
        self.assertEqual(list(cies.values()), [0x1B])
        self.assertEqual(ins.parse_eh_frame(eh + b"\x00" * 8, 0x4000)[1],
                         [(0x5000, 0x40)])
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
                     lambda: ins.parse_eh_frame(eh, -1)):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._read_records(raw)
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 2889)
        self.assertEqual(rec["window"],
                         {"end": "0x63d4289", "size_bytes": 280,
                          "start": "0x63d4171", "strict_lines": 70})
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d4171..0x63d4289")
        self.assertEqual(rec["exhibits"][0]["calls_total"], 5)
        out, skipped = [], []
        ins.collect(rec, out, skipped)
        # exhibit range plus the window record, both the window itself
        self.assertEqual((out, skipped),
                         ([(ins.WIN_START, ins.WIN_END)] * 2, []))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_18rsp_2sites.hex",
            "bintableinit_caller_walk_18rsp_2sites.objdump.txt"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_18rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 280)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":70.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":70}'), {"a": 70})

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
                 for a, mn, op in strict if mn == "call"]
        self.assertEqual(calls, [
            (0x63D41A9, "63d9880"), (0x63D41B7, "63d3f0e"),
            (0x63D4244, "63d9880"), (0x63D4255, "63d4048"),
            (0x63D4271, "63f0d70")])
        self.assertEqual(dict(Counter(t for _a, t in calls))["63d9880"], 2)
        self.assertEqual([a for a, t in calls if t == "63d9700"], [])
        jumps = [(a, mn, ins.jump_target(op))
                 for a, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 10)
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"],
            [(0x63D41F6, 0x63637F0), (0x63D422B, 0x6363260),
             (0x63D4284, 0x63BD6C0)])
        self.assertEqual(
            [(a, t) for a, mn, t in jumps
             if not (ins.WIN_START <= t < ins.WIN_END)],
            [(0x63D41F6, 0x63637F0), (0x63D422B, 0x6363260),
             (0x63D4284, 0x63BD6C0)])
        self.assertEqual([a for a, mn, op in strict if mn == "push"],
                         [0x63D4171, 0x63D4173, 0x63D417E])
        self.assertEqual(len([a for a, mn, op in strict if mn == "pop"]), 9)
        self.assertEqual([a for a, mn, op in strict if mn == "ret"], [])
        self.assertEqual([a for a, mn, op in strict if mn == "bsr"], [])
        self.assertEqual([a for a, mn, op in strict if mn == "lock"], [])
        self.assertEqual([a for a, mn, op in strict if "%fs:0x28" in op],
                         [0x63D4189, 0x63D41D6, 0x63D4208, 0x63D4266])
        self.assertEqual([a for a, mn, op in strict
                          if "0x198(%rsp)" in op],
                         [0x63D4192, 0x63D41CE, 0x63D4200, 0x63D425E])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, mn, op in strict}
        for lea, mov, jne, rejoin in (
                (0x63D41A1, 0x63D41A6, 0x63D419F, 0x63D41AE),
                (0x63D423C, 0x63D4241, 0x63D423A, 0x63D4249)):
            self.assertEqual(by_addr[lea], ("lea", "0x18(%rsp),%r12"))
            self.assertEqual(by_addr[mov], ("mov", "%r12,%rdi"))
            self.assertEqual(by_addr[jne][0], "jne")
            self.assertEqual(ins.jump_target(by_addr[jne][1]), lea + 0x10)
            self.assertEqual(by_addr[rejoin][0], "mov")
        self.assertEqual(by_addr[0x63D41AE], ("mov", "%r12,%rsi"))
        self.assertEqual(by_addr[0x63D4249], ("mov", "%r12,%rdx"))
        self.assertEqual(by_addr[0x63D4182], ("sub", "$0x1a0,%rsp"))
        self.assertEqual([a for a, mn, op in strict
                          if (mn, op) == ("add", "$0x1a0,%rsp")],
                         [0x63D41E5, 0x63D4213, 0x63D4276])
        self.assertEqual(by_addr[0x63D41C7],
                         ("cmpb", "$0x0,0x9(%rsp)"))
        self.assertEqual(by_addr[0x63D41FB], ("cmp", "$0x23,%eax"))
        self.assertEqual(ins.jump_target(by_addr[0x63D41FE][1]), 0x63D4230)
        self.assertEqual(by_addr[0x63D4177], ("lea", "0x1b0(%rdi),%rsi"))
        self.assertEqual(by_addr[0x63D4230], ("lea", "0x1b0(%rbx),%rdx"))

    def test_metaclass_eq_foreign_object_refused(self):
        class EqMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class Foreign(metaclass=EqMeta):
            def __bytes__(self):
                return b"foreign"

            def __bool__(self):
                return True

        foreign = Foreign()
        self.assertTrue(type(foreign) == bytes)
        with self.assertRaises(ValueError):
            ins._data(foreign)
        with self.assertRaises(ValueError):
            ins._strict_tuples(foreign)
        with self.assertRaises(ValueError):
            ins.check("foreign detail", True, foreign)
        self.assertEqual(ins.main(foreign), 2)
        self.assertEqual(ins._data(b"ok"), b"ok")
        self.assertEqual(ins._data(bytearray(b"ok")), b"ok")

    def test_main_identity(self):
        ins._validate_tables()
        self.assertEqual(ins.main(["--bogus"]), 2)
        self.assertEqual(ins.main("x"), 2)
        self.assertEqual((ins.WIN_START, ins.WIN_END),
                         (0x63D4171, 0x63D4289))
        self.assertEqual(ins.NAME, "bintableinit_caller_walk_18rsp_2sites")


if __name__ == "__main__":
    unittest.main()
