import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_resolver_noloader_dead_duff as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff")
NAME = "lockwait_caller_1site_resolver_noloader_dead_duff"
GOOD = " 63a01c0:\tf3 0f 1e fa          \tendbr64"


def packet_lines():
    return walk.strict_lines(
        (PACKET / (NAME + ".objdump.txt")).read_text(encoding="utf-8"))


def synthetic_elf(eh=b"", extra_sections=()):
    """Minimal ELF64: null, .eh_frame (va 0x4000), .shstrtab."""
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
    def test_check_read_toff_identity(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("identity positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        # Merged exact guard: TypeError, exact message.
        for call in (lambda: walk.check(123, True),
                     lambda: walk.check("x", "yes"),
                     lambda: walk.check("x", 1),
                     lambda: walk.toff(True),
                     lambda: walk.toff(4096.0),
                     lambda: walk.toff("0x1000")):
            with self.assertRaisesRegex(
                    TypeError, "exact str name and bool condition"
                    "|toff requires exact int va"):
                call()
        for call in (
                lambda: walk.check("x", False, 123),
                lambda: walk.check("", True),
                lambda: walk.read(123),
                lambda: walk.read(""),
                lambda: walk.read(b"packet/records.json"),
                lambda: walk.read("/nonexistent/x"),
                lambda: walk.read(str(PACKET)),
                lambda: walk.toff(-1),
                lambda: walk.toff(0),
                lambda: walk.toff(0xFFF),
                lambda: walk.toff(1 << 70)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(walk.START), walk.START - 0x1000)
        raw = walk.read(PACKET / "records.json")  # Path spelling kept
        self.assertEqual(len(raw), 43794)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 185)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual(addrs[0], 0x63A01C0)
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63a01c4:\t00 \n"), [GOOD])
        for bad in (
                " 63a0ad0:\tf3 0f 1e fa\tENDBR64",
                " 63a315A:\tF3 0F 1E FA\tendbr64",
                " 63a0ad0:\tzz zz\tendbr64",
                " 63a0ad0:\tf\tendbr64",
                " 63a0ad0x:\tf3\tendbr64",
                " 63a0ad0:\tf3 endbr64",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63a0100:\t90\tnop",
                GOOD + "\r",
                " 63a0ad0:\tf3\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_dst_canon_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63A01C0)
        self.assertEqual(walk.mnemonic_of(GOOD), "endbr64")
        self.assertEqual(walk.operands_of(GOOD), "")
        lea = (" 63a01c6:\t4c 8d 3d d3 1f 37 00 \tlea    "
               "0x371fd3(%rip),%r15        # 67121a0 <sym+0x1>")
        # This tool's recorded spelling keeps the comment annotation.
        self.assertIn("# 67121a0", walk.operands_of(lea))
        self.assertEqual(walk.dst_reg(lea), "%r15")
        self.assertEqual(walk.canon(walk.dst_reg(lea)), "r15")
        cmpb = " 63a0c2e:\t80 7c 24 50 00       \tcmpb   $0x0,0x50(%rsp)"
        self.assertIsNone(walk.dst_reg(cmpb))
        self.assertEqual(walk.dst_reg(" 401000:\t90\tmov %rax,%rbx"),
                         "%rbx")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    " 401000:\t90\tmov %rax,",
                    " 401000:\t90\tMOV %rax,%rbx"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.dst_reg(bad)
        self.assertEqual(walk.canon("%r8d"), "r8")
        self.assertEqual(walk.canon("rax"), "rax")
        self.assertEqual(walk.canon("%spl"), "rsp")
        self.assertEqual(walk.canon("%ah"), "rax")
        self.assertIsNone(walk.canon(None))
        for bad in ("%r16", "%r99d", "%%rax", " rax ", "", 123,
                    "0x18(%rsp)"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.canon(bad)

    def test_parse_int_range_collect_identity(self):
        self.assertEqual(walk.parse_int("0x63a01c0"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63a01c0..0x63a0478"),
                         (walk.START, walk.END))
        self.assertEqual(walk.parse_range(" 0x10 .. 0x20 (16 bytes) "),
                         (16, 32))
        self.assertEqual(walk.parse_range([16, "0x20"]), (16, 32))
        for bad in ("0x20..0x10", "0x10..0x10", "0x10..0x20 (15 bytes)",
                    (16, 32), [True, 32], "16..32", "0x10...0x20",
                    None, 123, [16], [16, 32, 48]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_range(bad)
        out, skipped = [], []
        walk.collect_ranges(
            {"exhibits": [{"range": "0x10..0x20"},
                          {"range": "0x20..0x10"}, "junk",
                          {"start": True, "end": 32}],
             "census": {"exhibits": [{"range": "0x30..0x40"}]}},
            out, skipped)
        self.assertEqual(out, [(16, 32)])
        self.assertEqual(len(skipped), 3)
        # Prior corpus keeps original counting: unparseable ranges,
        # junk entries and non-list exhibits are ignored, not
        # skipped; only a bad start/end pair counts as skipped.
        pout, pskipped = [], []
        walk._collect_prior_ranges(
            {"exhibits": [{"range": "0x10..0x20"},
                          {"range": "not-a-range"}, "junk",
                          {"start": "zz", "end": 32}],
             "windows": "not-a-list",
             "census": {"exhibits": [{"range": "0x30..0x40"}]}},
            pout, pskipped)
        self.assertEqual(pout, [(16, 32)])
        self.assertEqual(pskipped, [("start", "end")])
        cycle = {}
        cycle["self"] = cycle
        for call in (lambda: walk.collect_ranges(cycle, [], []),
                     lambda: walk.collect_ranges({}, (), []),
                     lambda: walk.collect_ranges(({"exhibits": []},), [], [])):
            with self.assertRaises(ValueError):
                call()

    def test_leb_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.uleb(b"\x81\x80\x80\x00", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.sections(bytearray(data))  # preserved spelling
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            for bad in ("x" * 100, b"\x7fELF", None, 42):
                with self.assertRaises(ValueError):
                    walk.sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.sections(bytes(changed))
        secs = walk.sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            fdes = walk.parse_eh_frame(Path(path).read_bytes())
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        self.assertEqual(walk.parse_eh_frame(synthetic_elf(cie_fde())),
                         [(0x5000, 0x5040)])
        self.assertEqual(
            walk.parse_eh_frame(synthetic_elf(cie_fde() + b"\x00" * 8)),
            [(0x5000, 0x5040)])
        eh = cie_fde()
        bad_ehs = [
            eh + b"\x00\x00\x00\x00\x01",
            eh[:-4],
            eh + eh[len(eh) // 2:],
            cie_fde(rng=0),
        ]
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        bad_ehs.append(bytes(orphan))
        for bad in bad_ehs:
            with self.assertRaises(ValueError):
                walk.parse_eh_frame(synthetic_elf(bad))
        with self.assertRaises(ValueError):
            walk.parse_eh_frame("x" * 100)

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        self.assertEqual(rec["window"], {"bytes": 696,
                                         "range": "0x63a01c0..0x63a0478",
                                         "strict": 185})
        self.assertEqual(rec["census"]["strict"], 185)
        self.assertEqual(rec["census"]["calls"], 5)
        self.assertEqual(rec["census"]["canary"], True)
        self.assertEqual(rec["sites"], {"bin_table_init": 0, "bsr": 0,
                                        "lock_wait": 1, "lu_miss": 0,
                                        "second_handler": 0})
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)] * 2)
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / (NAME + ".hex")).read_bytes()
        self.assertEqual(len(hexb), 696)
        # EXPECT pins every strict line of the exhibit.
        by_addr = {walk.addr_of(line): line for line in packet_lines()}
        self.assertEqual(len(walk.EXPECT), 185)
        for addr, mn, ops in walk.EXPECT:
            self.assertIn(addr, by_addr)
            self.assertEqual(walk.mnemonic_of(by_addr[addr]), mn)
            self.assertIn(ops, walk.operands_of(by_addr[addr]))

    def test_records_manifest_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":187.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":187}'), {"a": 187})
        self.assertEqual(walk._read_records(b'{"a":true,"b":null}'),
                         {"a": True, "b": None})
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  MANIFEST.sha256\n",
                    good + good,
                    "a" * 64 + " records.json\n",
                    "a" * 64 + "  records.json",
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._manifest_entries(bad)

    def test_packet_census_recompute(self):
        lines = packet_lines()
        calls = [line for line in lines if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 5)
        targets = Counter(
            int(re.search(r"\tcall\s+([0-9a-f]+)", line).group(1), 16)
            for line in calls)
        self.assertEqual(sum(targets.values()), 5)
        rets = [line for line in lines if walk.mnemonic_of(line) == "ret"]
        self.assertEqual([walk.addr_of(line) for line in rets],
                         [0x63A0267])
        self.assertEqual(
            Counter(walk.mnemonic_of(line) for line in lines)["endbr64"],
            1)

    def test_main_argv_tables_cache_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)
        fingerprint = [["research/x/records.json", 10]]
        good = {"fingerprint": fingerprint,
                "priors": [[0x1000, 0x2000]], "pskipped": []}
        self.assertEqual(walk._cache_entries(good, fingerprint),
                         ([(0x1000, 0x2000)], []))
        for bad in (dict(good, priors=[[0x2000, 0x1000]]),
                    dict(good, priors=[[True, 0x2000]]),
                    dict(good, priors=[[0x1000, 0x2000, 3]]),
                    dict(good, extra=1),
                    dict(good, fingerprint=[])):
            self.assertIsNone(walk._cache_entries(bad, fingerprint))


if __name__ == "__main__":
    unittest.main()
