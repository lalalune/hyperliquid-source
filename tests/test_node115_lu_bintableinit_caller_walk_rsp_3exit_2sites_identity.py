import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_rsp_3exit_2sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit")
GOOD = ' 63c89c0:\t41 56                \tpush   %r14'


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_walk_rsp_3exit_2sites.objdump.txt")
        .read_text(encoding="utf-8"))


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
    # ELF64 header + PT_LOAD (va 0x400000 == offset 0) + PT_DYNAMIC
    # pointing at two RELA entries (one RELATIVE) and one PLT entry.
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
    def setUp(self):
        walk.priors.clear()
        walk.skipped = 0

    def test_check_identity(self):
        before = len(walk.PASS)
        walk.check("identity positive control", True)
        self.assertEqual(walk.PASS[-1], "identity positive control")
        self.assertEqual(len(walk.PASS), before + 1)
        walk.check("identity count detail", True, 201)
        for call in (
                lambda: walk.check(123, True),
                lambda: walk.check("x", "yes"),
                lambda: walk.check("x", 1),
                lambda: walk.check("x", False, {"a": 1}),
                lambda: walk.check("x", False, 1.5),
                lambda: walk.check("x", False, True),
                lambda: walk.check("", True),
                lambda: walk.check(" x ", True)):
            with self.assertRaises(ValueError):
                call()

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 201)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63C89C0, 0x63C8D55))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63c89c2:\t00 00 \n"), [GOOD])
        for bad in (
                " 63c89c0:\t41 56\tPUSH   %r14",
                " 63C89C0:\t41 56\tpush   %r14",
                " 63c89c0:\tzz zz\tpush   %r14",
                " 63c89c0:\t4\tpush   %r14",
                " 63c89c0x:\t41\tpush   %r14",
                " 63c89c0:\t41 push   %r14",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63c89b0:\t90\tnop",
                GOOD + "\r",
                " 63c89c0:\t41\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_and_toff_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63C89C0)
        self.assertEqual(walk.mnemonic_of(GOOD), "push")
        self.assertEqual(walk.operands_of(GOOD), "%r14")
        lea = (" 63c8c93:\t48 8d 35 66 8d 14 00 \tlea    "
               "0x148d66(%rip),%rsi        # 6511a00 <__register_atfork@plt>")
        self.assertEqual(walk.operands_of(lea), "0x148d66(%rip),%rsi")
        self.assertEqual(walk.toff(0x63C89C0), 0x63C79C0)
        for bad in ("hello", "", "push %r14", None,
                    "-1:\t90\tnop", " 63C89C0:\t41\tpush   %r14"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)
        for bad in (True, "0x63c89c0", 0xFFF, -1, None, 1.5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.toff(bad)

    def test_num_collect_identity(self):
        self.assertEqual(walk.num(0x63C89C0), 0x63C89C0)
        self.assertEqual(walk.num("0x63c89c0"), 0x63C89C0)
        self.assertEqual(walk.num("104630720"), 104630720)
        for bad in (True, 1.5, " 0x10 ", "+0x10", "0x1_0", "", None, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.num(bad)
        walk.collect(
            {"exhibits": [{"range": "0x63c89c0..0x63c8d5a"},
                          {"range": " 0x63C89C0 .. 0x63C8D5A (922 bytes)"},
                          {"range": [0x200000, "0x300000"]}],
             "windows": {"w": {"start": "0x400000", "end": 0x500000}},
             "cited": {"exhibits": [{"range": "0x600000..0x700000"}]},
             "fde": {"range": "0x600000..0x700000"}})
        self.assertEqual(walk.priors,
                         [(walk.START, walk.END), (walk.START, walk.END),
                          (0x200000, 0x300000), (0x400000, 0x500000)])
        self.assertEqual(walk.skipped, 0)
        walk.priors.clear()
        walk.collect(
            {"exhibits": [{"range": "0x300000..0x200000"},
                          {"range": [True, 0x300000]},
                          {"range": "0x200000..0x300000..0x400000"},
                          {"range": "0x200000..0x300000 (999 bytes)"},
                          "nope",
                          {"range": "garbage"}],
             "windows": [{"start": True, "end": 0x300000}]})
        self.assertEqual(walk.priors, [])
        self.assertEqual(walk.skipped, 7)
        cycle = {}
        cycle["self"] = cycle
        with self.assertRaises(ValueError):
            walk.collect(cycle)

    def test_leb_read_encoded_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        self.assertEqual(walk.read_encoded(b"\x01\x00\x00\x00", 0, 0x0B),
                         (1, 4))
        self.assertEqual(walk.read_encoded(b"\xff\xff\xff\xff", 0, 0x0B),
                         (-1, 4))
        self.assertEqual(walk.read_encoded(b"\x01" + b"\x00" * 7, 0, 0x00),
                         (1, 8))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x80\x00", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0),
                     lambda: walk.read_encoded(b"\x01", 0, 0x04),
                     lambda: walk.read_encoded(b"\x01" * 8, 0, 0x07),
                     lambda: walk.read_encoded(b"\x01" * 8, 0, True),
                     lambda: walk.read_encoded(b"\x01" * 8, -1, 0x04)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(bytearray(data))
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            self.assertEqual(len(secs[".eh_frame"]), 3)
            for bad in ("x" * 100, b"\x7fELF", b"garbage", b"", None, 42):
                with self.assertRaises(ValueError):
                    walk.parse_sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.parse_sections(bytes(changed))
        secs = walk.parse_sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.parse_sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(data)
            fdes = walk.parse_fdes(data, secs)
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        eh = cie_fde()
        data = synthetic_elf(eh)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        data = synthetic_elf(eh + b"\x00" * 8)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        bad_ehs = [
            eh + b"\x00\x00\x00\x00\x01",
            eh[:-4],
            cie_fde(rng=0),
        ]
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        bad_ehs.append(bytes(orphan))
        for bad in bad_ehs:
            data = synthetic_elf(bad)
            secs = walk.parse_sections(data)
            with self.assertRaises(ValueError):
                walk.parse_fdes(data, secs)
        for call in (lambda: walk.parse_fdes("x" * 100, {}),
                     lambda: walk.parse_fdes(b"\x00" * 64, None),
                     lambda: walk.parse_fdes(b"\x00" * 64, {}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": ("x", 0, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": (0x4000, 60, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x01" * 64, {".eh_frame": (0x4000, 0, 16)})):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 4938)
        self.assertEqual(rec["window"]["start"], "0x63c89c0")
        self.assertEqual(rec["window"]["end"], "0x63c8d5a")
        self.assertEqual(rec["window"]["bytes"], 922)
        self.assertEqual(rec["window"]["strict_lines"], 201)
        self.assertEqual(rec["window"]["calls_total"], 5)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63c89c0..0x63c8d5a")
        self.assertEqual(rec["packet"],
                         "RE-001-node115-lu-bintableinit-caller-"
                         "2sites-walk-rsp-3exit")
        walk.collect(rec)
        self.assertEqual(walk.skipped, 0)
        self.assertEqual(walk.priors, [(walk.START, walk.END)])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_rsp_3exit_2sites.hex', 'bintableinit_caller_walk_rsp_3exit_2sites.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET
                / "bintableinit_caller_walk_rsp_3exit_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 922)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":201.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":201}'), {"a": 201})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  ../../etc/passwd\n",
                    "a" * 64 + "  ../../../tools/../etc/passwd\n",
                    "a" * 64 + "  *records.json\n",
                    "a" * 64 + "  MANIFEST.sha256\n",
                    good + good,
                    "a" * 64 + " records.json\n",
                    "a" * 64 + "  records.json",
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._manifest_entries(bad)

    def test_packet_census_recompute(self):
        lines = packet_lines()
        ct = walk.call_targets(lines)
        self.assertEqual(ct, [(0x63C8A6E, 0x63D9880),
                              (0x63C8C16, 0x63D9880),
                              (0x63C8CA9, 0x63D9700),
                              (0x63C8D28, 0x63F0D70),
                              (0x63C8D50, 0x63D9700)])
        self.assertEqual(dict(Counter(t for _a, t in ct)),
                         {0x63D9880: 2, 0x63D9700: 2, 0x63F0D70: 1})
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), m.group(1),
                              int(m.group(2), 16)))
        self.assertEqual(len(jumps), 32)
        self.assertEqual(len(set(t for _a, _k, t in jumps)), 22)
        self.assertEqual(
            [(a, t) for a, k, t in jumps
             if k == "jmp" and not walk.START <= t < walk.END],
            [(0x63C8A5F, 0x63637F0), (0x63C8B3B, 0x63BD6C0),
             (0x63C8B73, 0x6363260)])
        self.assertEqual([a for a, k, t in jumps
                          if k == "jne" and t == 0x63C8D28],
                         [0x63C8A44, 0x63C8B17, 0x63C8B51])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "push"],
                         [0x63C89C0, 0x63C89C2, 0x63C89C4,
                          0x63C89C6, 0x63C89CA])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "%fs:0x28" in l],
                         [0x63C89DC, 0x63C8A3B, 0x63C8B0E, 0x63C8B48])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "0x188(%rsp)" in l],
                         [0x63C89E5, 0x63C8A33, 0x63C8B06, 0x63C8B40])
        for mnemonic in ("ret", "bsr", "lock", "endbr64"):
            self.assertEqual([walk.addr_of(l) for l in lines
                              if walk.mnemonic_of(l) == mnemonic], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "add"
                          and walk.operands_of(l) == "$0x190,%rsp"],
                         [0x63C8A4A, 0x63C8B21, 0x63C8B57])

    def test_packet_site_blocks_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        index = {walk.addr_of(line): i for i, line in enumerate(lines)}
        self.assertEqual(walk.operands_of(by_addr[0x63C8A68]), "%rsp,%r12")
        self.assertEqual(walk.operands_of(by_addr[0x63C8A6B]), "%r12,%rdi")
        self.assertEqual(walk.operands_of(by_addr[0x63C8C10]), "%rsp,%r14")
        self.assertEqual(walk.operands_of(by_addr[0x63C8C13]), "%r14,%rdi")
        jumps = []
        for line in lines:
            m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), m.group(1),
                              int(m.group(2), 16)))
        for block, je, test_ops in ((0x63C8A68, 0x63C89F2, "%rdi,%rdi"),
                                    (0x63C8C10, 0x63C8ADC, "%rbp,%rbp")):
            self.assertEqual(
                [(a, k) for a, k, t in jumps if t == block], [(je, "je")])
            test_line = lines[index[je] - 1]
            self.assertEqual(walk.mnemonic_of(test_line), "test")
            self.assertEqual(walk.operands_of(test_line), test_ops)
        for site, rejoin in ((0x63C8A6E, 0x63C89F4), (0x63C8C16, 0x63C8AE2),
                             (0x63C8CA9, 0x63C8A28), (0x63C8D50, 0x63C8B03)):
            after = lines[index[site] + 1:index[site] + 4]
            self.assertTrue(any(
                walk.mnemonic_of(l) == "jmp"
                and walk.operands_of(l).startswith("%x " % rejoin)
                for l in after))
        self.assertEqual([walk.addr_of(l) for l in lines if "6511a00" in l],
                         [0x63C8C93, 0x63C8D37])
        self.assertEqual([walk.addr_of(l) for l in lines if "6727a00" in l],
                         [])
        self.assertEqual(
            [(walk.addr_of(l), walk.operands_of(l)) for l in lines
             if "%r13,0x140(%rsi)" in l],
            [(0x63C8C49, "%r13,0x140(%rsi)")])

    def test_main_dyn_enclosing_call_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)
        self.assertEqual(walk.dyn_entries(synthetic_dyn()), (2, 1, 1))
        for path in ("/bin/ls", sys.executable):
            total, rel, plt = walk.dyn_entries(Path(path).read_bytes())
            self.assertGreater(total, 0)
            self.assertLessEqual(rel, total)
            self.assertGreater(plt, 0)
        bad = bytearray(synthetic_dyn())
        struct.pack_into("<Q", bad, 0x200 + 16 + 8, 47)
        with self.assertRaises(ValueError):
            walk.dyn_entries(bytes(bad))
        with self.assertRaises(ValueError):
            walk.dyn_entries(b"garbage")
        fdes = [(0x1000, 0x1100), (walk.START, walk.END)]
        self.assertEqual(walk.enclosing(walk.START, fdes),
                         (walk.START, walk.END))
        self.assertIsNone(walk.enclosing(0x500, fdes))
        for call in (lambda: walk.enclosing(True, fdes),
                     lambda: walk.enclosing(walk.START, []),
                     lambda: walk.enclosing(walk.START, list(reversed(fdes))),
                     lambda: walk.enclosing(walk.START, [(0x2000, 0x1000)]),
                     lambda: walk.call_targets(
                         [" 63c89c0:\tff d0\tcall   *%rax"]),
                     lambda: walk.call_targets("not lines")):
            with self.assertRaises(ValueError):
                call()


if __name__ == "__main__":
    unittest.main()
