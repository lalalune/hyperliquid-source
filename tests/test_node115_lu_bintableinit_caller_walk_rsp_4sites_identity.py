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
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_rsp_4sites as ins  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp")
GOOD = ' 63c8d60:\t41 57                \tpush   %r15'


def packet_lines():
    return (PACKET / "bintableinit_caller_walk_rsp_4sites.objdump.txt") \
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
        ins.check("identity count detail", True, 411)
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
                         ("63c8d60", "41 57", "push", "%r15"))
        self.assertEqual(ins.parse_line(
            " 63c94ca:\te8 a1 78 02 00\tcall   63f0d70 <__stack_chk_fail@plt>"),
            ("63c94ca", "e8 a1 78 02 00", "call",
             "63f0d70 <__stack_chk_fail@plt>"))
        for header in ("", "artifacts/node/115/hl-node:     file format "
                       "elf64-x86-64", "Disassembly of section .text:",
                       "00000000063c8d60 <sym+0x1>:",
                       " 63c8d8f:\t00 00 "):
            self.assertIsNone(ins.parse_line(header))
        for bad in (
                " 63C8D60:\t41 54\tpush   %r12",
                " 063c8d60:\t41 54\tpush   %r12",
                " 63c8d60:\tzz zz\tpush   %r12",
                " 63c8d60:\t4\tpush   %r12",
                " 63c8d60:\t41 57\tPUSH   %r12",
                "garbage line",
                GOOD + "\r",
                " 63c8d60:\t41\t"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.parse_line(bad)
        for bad in (123, None, GOOD.encode()):
            with self.assertRaises(ValueError):
                ins.parse_line(bad)

    def test_strict_tuples_packet_and_identity(self):
        strict = ins._strict_tuples(packet_lines())
        self.assertEqual(len(strict), 411)
        self.assertEqual(strict[0], ("63c8d60", "41 57", "push", "%r15"))
        self.assertEqual(strict[-1][0], "63c94f7")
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
             " 63c8d62:\t45 31 c0\txor    %r8d,%r8d"]),
            [ins.parse_line(GOOD),
             ("63c8d62", "45 31 c0", "xor", "%r8d,%r8d")])
        for bad in (
                [GOOD, GOOD],
                [GOOD, " 63c8d63:\t90\tnop"],
                [" 63c8d8f:\t00 00 "],
                [GOOD, " 63c8d63:\t00 "],
                "not lines",
                [123]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._strict_tuples(bad)
        self.assertEqual(ins.toff(0x63C8D60), 0x63C7D60)
        for bad in (True, "0x63c8d60", 0xFFF, -1, None, 1.5):
            with self.assertRaises(ValueError):
                ins.toff(bad)

    def test_strict_lines_and_helpers_identity(self):
        lines = packet_lines()
        strict = ins.strict_lines("\n".join(lines))
        self.assertEqual(len(strict), 411)
        self.assertEqual(ins.addr_of(GOOD), 0x63C8D60)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.operands_of(GOOD), "%r15")
        call = [l for l in strict if "\tcall" in l and "63d9880" in l][0]
        self.assertEqual(ins.tgt_of(call), 0x63D9880)
        self.assertIsNone(ins.tgt_of(GOOD))
        tuples = ins._strict_tuples(lines)
        self.assertEqual(ins.line_at(tuples, "63c8fc6")[2], "call")
        self.assertIsNone(ins.line_at(tuples, "63c8d61"))
        self.assertEqual(
            [p[0] for p in ins.lines_after(tuples, "63c8fc6", 2)],
            ["63c8fcb", "63c8fce"])
        self.assertEqual(
            [p[0] for p in ins.window_lines(tuples, "63c8ee7", 2)],
            ["63c8edd", "63c8edf", "63c8ee7"])
        for call in (lambda: ins.strict_lines("garbage\n"),
                     lambda: ins.addr_of("garbage"),
                     lambda: ins.tgt_of("garbage"),
                     lambda: ins.line_at(tuples, "XYZ"),
                     lambda: ins.window_lines(tuples, "63c8d61", 2),
                     lambda: ins.lines_after(tuples, "63c8fc6", -1),
                     lambda: ins.lines_after(tuples, "63c8fc6", True)):
            with self.assertRaises(ValueError):
                call()

    def test_num_collect_identity(self):
        self.assertEqual(ins.num(0x63C8D60), 0x63C8D60)
        self.assertEqual(ins.num("0x63c8d60"), 0x63C8D60)
        self.assertEqual(ins.num(" 0x63c8d60 "), 0x63C8D60)
        self.assertEqual(ins.num("63c8d60"), 0x63C8D60)  # bare hex, as before
        for bad in (True, 1.5, -1, "+0x10", "-0x10", "0x1_0", "", None, [],
                    "0x", "12 34"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins.num(bad)
        out, skipped = [], [0]
        ins.collect(
            {"exhibits": [{"range": "0x63c8d60..0x63c94fc"},
                          {"range": [0x200000, "0x300000"]},
                          {"start": "0x400000", "end": 0x500000}],
             "windows": {"w": {"range": " 0x600000 .. 0x700000 "
                                         "(1048576 bytes)"}},
             "census": {"exhibits": [{"range": "0x800000..0x900000"}]},
             "fde": {"range": "0x800000..0x900000"}},
            out, skipped)
        self.assertEqual(out, [(0x63C8D60, 0x63C94FC), (0x200000, 0x300000),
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
        self.assertEqual(len(raw), 6177)
        self.assertEqual(rec["packet"], ins.SLUG)
        self.assertEqual(rec["fde"]["start"], "0x63c8d60")
        self.assertEqual(rec["fde"]["end"], "0x63c94fc")
        self.assertEqual(rec["fde"]["bytes"], 1948)
        self.assertEqual(rec["fde"]["strict"], 411)
        self.assertEqual(rec["fde"]["calls"], 14)
        self.assertEqual(rec["fde"]["rets"], 0)
        self.assertIsNone(rec["fde"]["ret_at"])
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63c8d60..0x63c94fc")
        self.assertEqual(
            [x["site"] for x in rec["bin_table_init_sites"]],
            ["0x" + a for a in ins.BTI_SITES])
        self.assertEqual(
            [x["site"] for x in rec["lu_miss_sites"]],
            ["0x" + a for a in ins.MISS_SITES])
        out, skipped = [], [0]
        ins.collect(rec, out, skipped)
        self.assertEqual((out, skipped), ([ins.WINDOW], [0]))
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        self.assertEqual(sorted(name for _d, name in entries), sorted([
            "README.md", "EVIDENCE.md", "records.json",
            "bintableinit_caller_walk_rsp_4sites.hex",
            "bintableinit_caller_walk_rsp_4sites.objdump.txt",
            "../../../tools/"
            "node115_lu_bintableinit_caller_walk_rsp_4sites.py",
            "../../../tests/test_node115_lu_bintableinit_"
            "caller_walk_rsp_4sites.py"]))
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_rsp_4sites.hex").read_bytes()
        self.assertEqual(len(hexb), 1948)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":411.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":false}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ins._read_records(bad)
        self.assertEqual(ins._read_records(b'{"a":411}'), {"a": 411})
        # ret_at is recorded null; null alone does not alias a count
        self.assertEqual(ins._read_records(b'{"a":null}'), {"a": None})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(ins._manifest_entries(good),
                         [("a" * 64, "records.json")])
        sibling = ("a" * 64 + "  ../../../tools/"
                   "node115_lu_bintableinit_caller_walk_rsp_4sites.py\n")
        self.assertEqual(len(ins._manifest_entries(sibling)), 1)
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  ../../etc/passwd\n",
                    "a" * 64 + "  ../../../etc/passwd\n",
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
            ("63c8d9d", "63d3a00"), ("63c8db0", "63f0b70"),
            ("63c8df1", "63f0b70"), ("63c8f1b", "63c3730"),
            ("63c8f2b", "63c3990"), ("63c8fc6", "63d9880"),
            ("63c9026", "63d9880"), ("63c908e", "63d9880"),
            ("63c9296", "63d9880"), ("63c9329", "63d9700"),
            ("63c93b9", "63d9700"), ("63c9449", "63d9700"),
            ("63c94ca", "63f0d70"), ("63c94f2", "63d9700")])
        self.assertEqual(dict(Counter(t for _a, t in calls))["63d9880"], 4)
        self.assertEqual([a for a, t in calls if t == "63d9700"],
                         ins.MISS_SITES)
        jumps = [(a, mn, op.split(" ", 1)[0])
                 for a, b, mn, op in strict if mn.startswith("j")]
        self.assertEqual(len(jumps), 68)
        self.assertEqual(
            [(a, t) for a, mn, t in jumps if mn == "jmp"],
            [("63c8f0d", "63637f0"), ("63c8f20", "63c8de5"),
             ("63c8f39", "63c8f18"), ("63c8fb9", "63bd6c0"),
             ("63c8fce", "63c8e06"), ("63c9015", "63c8e3e"),
             ("63c907e", "63c8e80"), ("63c90e2", "63c8ed8"),
             ("63c9125", "6363260"), ("63c918c", "63c90ca"),
             ("63c91f4", "63c9066"), ("63c9249", "63c8fec"),
             ("63c928b", "63c8f7f"), ("63c929b", "63c8f5e"),
             ("63c9308", "63c9142"), ("63c932e", "63c8ed8"),
             ("63c939b", "63c91aa"), ("63c93be", "63c8e80"),
             ("63c942b", "63c9212"), ("63c944e", "63c8e3e"),
             ("63c94c5", "63c8f7f"), ("63c94f7", "63c8f7f")])
        self.assertEqual(
            {a: t for a, mn, t in jumps if mn == "jmp"
             and not (ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1])},
            ins.EXIT_JMPS)
        self.assertTrue(all(ins.WINDOW[0] <= int(t, 16) < ins.WINDOW[1]
                            for _a, mn, t in jumps if mn != "jmp"))
        self.assertEqual([a for a, b, mn, op in strict if mn == "push"],
                         ["63c8d60", "63c8d67", "63c8d69", "63c8d6b",
                          "63c8d77", "63c8d7f"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "pop"],
                         ["63c8f03", "63c8f04", "63c8f05", "63c8f07",
                          "63c8f09", "63c8f0b", "63c8fab", "63c8fac",
                          "63c8fb1", "63c8fb3", "63c8fb5", "63c8fb7",
                          "63c9116", "63c911c", "63c911d", "63c911f",
                          "63c9121", "63c9123"])
        self.assertEqual([a for a, b, mn, op in strict if mn == "ret"], [])
        self.assertEqual([(a, op) for a, b, mn, op in strict
                          if mn == "lock"],
                         [("63c8ea3", "sub %r14,0x38(%r8)")])
        self.assertEqual([a for a, b, mn, op in strict if mn == "bsr"], [])
        self.assertEqual([a for a, b, mn, op in strict
                          if "%fs:0x28" in op],
                         ["63c8d8a", "63c8ee7", "63c8f8a", "63c90f8"])
        self.assertEqual([a for a, b, mn, op in strict
                          if "0x188(%rsp)" in op],
                         ["63c8d93", "63c8edf", "63c8f82", "63c90f0"])

    def test_packet_site_blocks_recompute(self):
        strict = ins._strict_tuples(packet_lines())
        by_addr = {a: (mn, op) for a, b, mn, op in strict}
        for block, mov, reg, je in (
                ("63c8fc0", "63c8fc3", "%r14", "63c8e00"),
                ("63c9020", "63c9023", "%r15", "63c8e5a"),
                ("63c9088", "63c908b", "%r14", "63c8eb2"),
                ("63c9290", "63c9293", "%r15", "63c8f58")):
            self.assertEqual(by_addr[block], ("mov", "%rsp," + reg))
            self.assertEqual(by_addr[mov], ("mov", reg + ",%rdi"))
            self.assertTrue(by_addr[je][1].startswith(block))
        for test_addr in ("63c8dfd", "63c8e57", "63c8eaf", "63c8f55"):
            self.assertEqual(by_addr[test_addr], ("test", "%rbx,%rbx"))
        self.assertEqual([a for a, b, mn, op in strict
                          if "6511a00" in op],
                         ["63c9310", "63c93a0", "63c9433", "63c94d9"])
        self.assertEqual(by_addr["63c8d83"], ("sub", "$0x198,%rsp"))
        self.assertEqual([a for a, b, mn, op in strict
                          if (mn, op) == ("add", "$0x198,%rsp")],
                         ["63c8ef6", "63c8f9d", "63c9107"])
        self.assertEqual(by_addr["63c8d60"], ("push", "%r15"))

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
                 / "node115_lu_bintableinit_caller_walk_rsp_4sites.py"),
             str(ROOT / "tests"
                 / "test_node115_lu_bintableinit_caller_walk_rsp_4sites.py")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("import-purity-ok", result.stdout)

    def test_run_verifier_env_is_child_only(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "orig_test_env",
            str(ROOT / "tests"
                / "test_node115_lu_bintableinit_caller_walk_rsp_4sites.py"))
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
            rc, _out = orig.run_verifier("/tmp")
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
        self.assertEqual(ins.WINDOW, (0x63C8D60, 0x63C94FC))
        self.assertEqual(ins.BTI_SITES,
                         ["63c8fc6", "63c9026", "63c908e", "63c9296"])
        self.assertEqual(ins.MISS_SITES,
                         ["63c9329", "63c93b9", "63c9449", "63c94f2"])
        self.assertEqual(ins.EXPECTED["strict"], 411)


if __name__ == "__main__":
    unittest.main()
